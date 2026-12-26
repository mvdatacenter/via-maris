package main

import (
	"context"
	"net/http"
	"testing"
	"time"
)

const keptNPM = "/bucket/advisories/npm/all.zip"

func newKeptExportEnv(t *testing.T) (*osvExport, *fakeStore, func() *advisoryDB) {
	t.Helper()
	t.Setenv("TEST_KEY_ID", "test-key")
	t.Setenv("TEST_SECRET", "test-secret")
	osv, osvSrv := newOSVExport(t)
	store, storeSrv := newFakeStore(t)
	kept := newObjectStore(Store{Endpoint: storeSrv.URL, Region: "test", Bucket: "bucket", AccessKeyIDEnv: "TEST_KEY_ID", SecretAccessKeyEnv: "TEST_SECRET"}, http.DefaultClient)
	osv.set(t, "npm", osvJSON("MAL-1", "npm", "evil", []string{"1.0.0"}))
	return osv, store, func() *advisoryDB {
		return &advisoryDB{source: osvSrv.URL, client: http.DefaultClient, kept: kept, eco: map[string]*ecosystemData{}}
	}
}

func wantLoaded(t *testing.T, db *advisoryDB, osv *osvExport, id string, downloads int) {
	t.Helper()
	if err := db.load(context.Background(), "npm"); err != nil {
		t.Fatal(err)
	}
	if as := db.lookup("npm", "evil"); len(as) != 1 || as[0].ID != id {
		t.Errorf("evil is listed by %v, want %s alone", as, id)
	}
	if osv.downloads["npm"] != downloads {
		t.Errorf("the export was downloaded %d times, want %d", osv.downloads["npm"], downloads)
	}
}

func TestARunningGatewayDownloadsAnExportOnlyWhenItChanges(t *testing.T) {
	osv, _, newDB := newKeptExportEnv(t)
	db := newDB()
	db.kept = nil
	wantLoaded(t, db, osv, "MAL-1", 1)

	db.eco["npm"].loaded = time.Now().Add(-time.Hour)
	wantLoaded(t, db, osv, "MAL-1", 1)
	if age, _ := db.age("npm"); age > time.Minute {
		t.Errorf("an export the source says is current has age %s", age)
	}

	osv.set(t, "npm", osvJSON("MAL-2", "npm", "evil", []string{"1.0.0"}))
	wantLoaded(t, db, osv, "MAL-2", 2)
}

func TestTheNextPassReadsTheKeptExportUntilItChanges(t *testing.T) {
	osv, _, newDB := newKeptExportEnv(t)
	wantLoaded(t, newDB(), osv, "MAL-1", 1)
	wantLoaded(t, newDB(), osv, "MAL-1", 1)

	osv.set(t, "npm", osvJSON("MAL-2", "npm", "evil", []string{"1.0.0"}))
	wantLoaded(t, newDB(), osv, "MAL-2", 2)
	wantLoaded(t, newDB(), osv, "MAL-2", 2)
}

func TestASecondRecheckPassDownloadsNoUnchangedExport(t *testing.T) {
	env := newRecheckEnv(t)
	env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
	env.gh.tarballs["/repos/mvdatacenter/app/tarball/main"] = tarball(t, map[string]string{"package-lock.json": "{}"})
	env.locked = []lockedPackage{{"mvdatacenter/app", "package-lock.json", "npm", "fsevents", "1.2.4"}}
	next, err := newRecheckRun(env.run.cfg, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	next.src = env.run.src

	for i, pass := range []*recheckRun{env.run, next} {
		if err := pass.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(env.am.alerts) != i+1 {
			t.Errorf("%d alerts after pass %d, want one from each", len(env.am.alerts), i+1)
		}
	}
	for _, eco := range env.run.cfg.Ecosystems {
		if n := env.osv.downloads[eco]; n != 1 {
			t.Errorf("two passes downloaded the %s export %d times, want 1", eco, n)
		}
	}
}

func TestADamagedKeptExportIsDownloadedAndReplaced(t *testing.T) {
	osv, store, newDB := newKeptExportEnv(t)
	wantLoaded(t, newDB(), osv, "MAL-1", 1)
	store.put(keptNPM, []byte("not a zip"))
	wantLoaded(t, newDB(), osv, "MAL-1", 2)
	wantLoaded(t, newDB(), osv, "MAL-1", 2)
}

func TestAnExportLoadsWhileTheStoreIsDown(t *testing.T) {
	osv, store, newDB := newKeptExportEnv(t)
	store.setFail(true)
	wantLoaded(t, newDB(), osv, "MAL-1", 1)
}

func TestAnUnreadableExportIsNotKept(t *testing.T) {
	osv, store, newDB := newKeptExportEnv(t)
	osv.zips["npm"] = []byte("not a zip")
	if err := newDB().load(context.Background(), "npm"); err == nil {
		t.Fatal("an export that is not a zip loaded")
	}
	if keys := store.keys(keptNPM); len(keys) != 0 {
		t.Errorf("kept %v", keys)
	}
}
