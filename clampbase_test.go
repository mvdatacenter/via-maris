package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func heldTransitiveYarnBase(t *testing.T, env *clampTestEnv) {
	t.Helper()
	hapi := env.reg.add(t, "@hapi/hapi", "21.4.11", 60*day, map[string]string{"@hapi/pez": "^6.1.2"})
	env.reg.add(t, "@hapi/pez", "6.1.2", 50*day, nil)
	pezHeld := env.reg.add(t, "@hapi/pez", "6.1.3", 3*day, nil)
	lock := fmt.Sprintf(`# yarn lockfile v1

"@hapi/hapi@^21.4.11":
  version "21.4.11"
  resolved "https://registry.yarnpkg.com/@hapi/hapi/-/hapi-21.4.11.tgz#%s"
  integrity %s
  dependencies:
    "@hapi/pez" "^6.1.2"

"@hapi/pez@^6.1.2":
  version "6.1.3"
  resolved "https://registry.yarnpkg.com/@hapi/pez/-/pez-6.1.3.tgz#%s"
  integrity %s
`, hapi.shasum, hapi.integrity, pezHeld.shasum, pezHeld.integrity)
	env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
	env.gh.branches["mvdatacenter/app:main"] = "main-1"
	env.gh.files["mvdatacenter/app@main-1:package.json"] = `{"name":"app","version":"1.0.0","dependencies":{"@hapi/hapi":"^21.4.11"}}` + "\n"
	env.gh.files["mvdatacenter/app@main-1:yarn.lock"] = lock
	env.gh.files["mvdatacenter/app@main-1:README.md"] = "app\n"
}

func TestClampDependabotRelocksHeldVersionOnBaseBranch(t *testing.T) {
	env := newClampTestEnv(t, 20)
	heldTransitiveYarnBase(t, env)
	before := fetchYarnLockTarballs(t, env.gw, env.gh.files["mvdatacenter/app@main-1:yarn.lock"])
	if before["@hapi/pez@6.1.3"] != http.StatusForbidden {
		t.Fatalf("base tarballs = %v, want @hapi/pez@6.1.3 refused", before)
	}

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 1 {
		t.Fatalf("ref updates = %+v, want one relock commit for main", env.gh.refUpdates)
	}
	up := env.gh.refUpdates[0]
	if up.Ref != baseClampBranch("main") || up.Force || len(up.Parents) != 1 || up.Parents[0] != "main-1" {
		t.Errorf("relock commit = %+v, want branch %s on main-1", up, baseClampBranch("main"))
	}
	if _, ok := up.Files["package.json"]; ok || len(up.Files) != 1 {
		t.Errorf("relock commit files = %v, want yarn.lock alone", up.Files)
	}
	after := fetchYarnLockTarballs(t, env.gw, up.Files["yarn.lock"])
	if after["@hapi/pez@6.1.2"] != http.StatusOK || after["@hapi/hapi@21.4.11"] != http.StatusOK || len(after) != 2 {
		t.Errorf("relocked tarballs = %v, want @hapi/hapi@21.4.11 and @hapi/pez@6.1.2 served", after)
	}
	if env.gh.branches["mvdatacenter/app:main"] != "main-1" {
		t.Errorf("main moved to %s; the relock must go through a pull request", env.gh.branches["mvdatacenter/app:main"])
	}
	if len(env.gh.createdPRs) != 1 {
		t.Fatalf("created pull requests = %v, want one", env.gh.createdPRs)
	}
	pr := env.gh.createdPRs[0]
	if pr["base"] != "main" || pr["head"] != baseClampBranch("main") {
		t.Errorf("pull request = %v, want %s into main", pr, baseClampBranch("main"))
	}
	wantContains(t, pr["body"], "yarn.lock: @hapi/pez (^6.1.2): 6.1.3 -> 6.1.2")

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 1 || len(env.gh.createdPRs) != 1 {
		t.Errorf("second pass wrote: ref updates %d, pull requests %d; want 1 and 1", len(env.gh.refUpdates), len(env.gh.createdPRs))
	}

	for _, f := range []string{"package.json", "yarn.lock", "README.md"} {
		env.gh.files["mvdatacenter/app@main-2:"+f] = env.gh.files["mvdatacenter/app@main-1:"+f]
	}
	env.gh.files["mvdatacenter/app@main-2:README.md"] = "app, moved\n"
	env.gh.branches["mvdatacenter/app:main"] = "main-2"
	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 2 || len(env.gh.createdPRs) != 1 {
		t.Fatalf("after main moved: ref updates %+v, pull requests %d; want 2 and 1", env.gh.refUpdates, len(env.gh.createdPRs))
	}
	moved := env.gh.refUpdates[1]
	if moved.Ref != baseClampBranch("main") || !moved.Force || moved.Parents[0] != "main-2" {
		t.Errorf("rebuilt relock = %+v, want forced onto main-2", moved)
	}
}

func TestClampDependabotRelocksHeldPackageLockOnBaseBranch(t *testing.T) {
	env := newClampTestEnv(t, 20)
	hapi := env.reg.add(t, "@hapi/hapi", "21.4.11", 60*day, map[string]string{"@hapi/pez": "^6.1.2"})
	env.reg.add(t, "@hapi/pez", "6.1.2", 50*day, nil)
	pezHeld := env.reg.add(t, "@hapi/pez", "6.1.3", 3*day, nil)
	lock, _ := marshalJSONNoEscape(map[string]any{
		"name": "web", "version": "1.0.0", "lockfileVersion": 3,
		"packages": map[string]any{
			"": map[string]any{"name": "web", "version": "1.0.0", "dependencies": map[string]string{"@hapi/hapi": "^21.4.11"}},
			"node_modules/@hapi/hapi": map[string]any{
				"version": "21.4.11", "resolved": "https://registry.npmjs.org/@hapi/hapi/-/hapi-21.4.11.tgz", "integrity": hapi.integrity,
				"dependencies": map[string]string{"@hapi/pez": "^6.1.2"},
			},
			"node_modules/@hapi/pez": map[string]any{"version": "6.1.3", "resolved": "https://registry.npmjs.org/@hapi/pez/-/pez-6.1.3.tgz", "integrity": pezHeld.integrity},
		},
	})
	env.gh.repos = []map[string]any{repo("mvdatacenter/app", false)}
	env.gh.branches["mvdatacenter/app:main"] = "main-1"
	env.gh.files["mvdatacenter/app@main-1:web/package.json"] = `{"name":"web","version":"1.0.0","dependencies":{"@hapi/hapi":"^21.4.11"}}`
	env.gh.files["mvdatacenter/app@main-1:web/package-lock.json"] = lock
	env.gh.files["mvdatacenter/app@main-1:web/node_modules/x/package-lock.json"] = "not a lockfile this pass reads"

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 1 || len(env.gh.createdPRs) != 1 {
		t.Fatalf("ref updates %+v, pull requests %v; want one relock pull request", env.gh.refUpdates, env.gh.createdPRs)
	}
	var relocked map[string]any
	if err := json.Unmarshal([]byte(env.gh.refUpdates[0].Files["web/package-lock.json"]), &relocked); err != nil {
		t.Fatal(err)
	}
	if v := relocked["packages"].(map[string]any)["node_modules/@hapi/pez"].(map[string]any)["version"]; v != "6.1.2" {
		t.Errorf("relocked @hapi/pez = %v, want 6.1.2", v)
	}
}

func TestClampDependabotFailsPassOnBaseBranchItCannotRelock(t *testing.T) {
	env := newClampTestEnv(t, 20)
	pezHeld := env.reg.add(t, "@hapi/pez", "6.1.3", 3*day, nil)
	env.gh.repos = []map[string]any{repo("mvdatacenter/app", false), repo("mvdatacenter/other", false)}
	env.gh.branches["mvdatacenter/app:main"] = "main-1"
	env.gh.files["mvdatacenter/app@main-1:package.json"] = `{"dependencies":{"@hapi/pez":"^6.1.3"}}`
	env.gh.files["mvdatacenter/app@main-1:yarn.lock"] = fmt.Sprintf(`# yarn lockfile v1

"@hapi/pez@^6.1.3":
  version "6.1.3"
  resolved "https://registry.yarnpkg.com/@hapi/pez/-/pez-6.1.3.tgz#%s"
  integrity %s
`, pezHeld.shasum, pezHeld.integrity)
	heldOther := env.reg.add(t, "left-pad", "1.3.1", 2*day, nil)
	env.reg.add(t, "left-pad", "1.3.0", 90*day, nil)
	env.gh.branches["mvdatacenter/other:main"] = "other-1"
	env.gh.files["mvdatacenter/other@other-1:package.json"] = `{"dependencies":{"left-pad":"^1.3.0"}}`
	env.gh.files["mvdatacenter/other@other-1:yarn.lock"] = fmt.Sprintf(`# yarn lockfile v1

left-pad@^1.3.0:
  version "1.3.1"
  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.1.tgz#%s"
  integrity %s
`, heldOther.shasum, heldOther.integrity)

	err := env.run.run(context.Background())
	if err == nil {
		t.Fatal("pass succeeded with a base branch it could not relock")
	}
	wantContains(t, err.Error(), "mvdatacenter/app@main", "@hapi/pez@6.1.3")
	if strings.Contains(err.Error(), "mvdatacenter/other") {
		t.Errorf("error %q names the base branch the pass relocked", err)
	}
	if len(env.gh.createdPRs) != 1 || !strings.HasPrefix(env.gh.prs["mvdatacenter/other"][0].Head.Ref, baseClampBranch("main")) {
		t.Errorf("created pull requests = %v, want the other repository's relock alone", env.gh.createdPRs)
	}
}

func TestClampDependabotChecksEveryDependabotBaseBranch(t *testing.T) {
	env := newClampTestEnv(t, 20)
	heldTransitiveYarnBase(t, env)
	for _, f := range []string{"package.json", "yarn.lock"} {
		env.gh.files["mvdatacenter/app@rel-1:"+f] = env.gh.files["mvdatacenter/app@main-1:"+f]
	}
	env.gh.files["mvdatacenter/app@main-1:yarn.lock"] = "# yarn lockfile v1\n"
	env.gh.files["mvdatacenter/app@main-1:package.json"] = `{"name":"app"}`
	env.gh.branches["mvdatacenter/app:release"] = "rel-1"
	pr := makePR(60, "dependabot[bot]", "mvdatacenter/app", "mvdatacenter/app", "dependabot/npm_and_yarn/x", "head-60", "rel-1")
	pr.Base.Ref = "release"
	env.gh.prs["mvdatacenter/app"] = []pullRequest{pr}
	env.gh.prFiles["mvdatacenter/app#60"] = []pullFile{{Filename: "README.md", Status: "modified"}}

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.createdPRs) != 1 || env.gh.createdPRs[0]["base"] != "release" || env.gh.createdPRs[0]["head"] != baseClampBranch("release") {
		t.Errorf("created pull requests = %v, want one relocking release", env.gh.createdPRs)
	}
}

func TestClampDependabotNamesBaseBranchTooLargeToList(t *testing.T) {
	env := newClampTestEnv(t, 20)
	heldTransitiveYarnBase(t, env)
	env.gh.truncateTrees = true
	err := env.run.run(context.Background())
	if err == nil {
		t.Fatal("pass succeeded over a base branch it could not list")
	}
	wantContains(t, err.Error(), "1 base branch(es) went unchecked, because their lockfiles could not be listed: mvdatacenter/app@main (GitHub truncated the recursive file listing)")
	if strings.Contains(err.Error(), "lock held versions") {
		t.Fatalf("pass error claims held versions on a branch it never read: %v", err)
	}
}

func TestClampDependabotFailsOnTreeListingWithoutEntries(t *testing.T) {
	env := newClampTestEnv(t, 20)
	heldTransitiveYarnBase(t, env)
	env.gh.treesWithoutEntries = true
	err := env.run.run(context.Background())
	if err == nil {
		t.Fatal("pass succeeded over a tree listing that carried no entries field")
	}
	wantContains(t, err.Error(), "the response carries no sha or tree")
	if len(env.gh.refUpdates) != 0 || len(env.gh.createdPRs) != 0 {
		t.Fatalf("pass wrote after an unreadable tree listing: refs=%v prs=%v", env.gh.refUpdates, env.gh.createdPRs)
	}
}

func TestClampDependabotReusesRelockBranchLeftByClosedPullRequest(t *testing.T) {
	env := newClampTestEnv(t, 20)
	heldTransitiveYarnBase(t, env)
	env.gh.branches["mvdatacenter/app:"+baseClampBranch("main")] = "stale-relock"

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 1 || !env.gh.refUpdates[0].Force || env.gh.refUpdates[0].Ref != baseClampBranch("main") {
		t.Fatalf("ref updates = %+v, want the leftover branch forced onto the new relock", env.gh.refUpdates)
	}
	if got := env.gh.branches["mvdatacenter/app:"+baseClampBranch("main")]; got != env.gh.refUpdates[0].SHA {
		t.Errorf("relock branch at %s, want %s", got, env.gh.refUpdates[0].SHA)
	}
	if len(env.gh.createdPRs) != 1 || env.gh.createdPRs[0]["base"] != "main" {
		t.Errorf("created pull requests = %v, want one into main", env.gh.createdPRs)
	}
}
