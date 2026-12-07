package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func lockV3(openid, jose string) string {
	return fmt.Sprintf(`{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "app",
      "version": "1.0.0",
      "dependencies": {
        "jose": "^%[2]s",
        "openid-client": "^%[1]s"
      }
    },
    "node_modules/jose": {
      "version": "%[2]s",
      "resolved": "https://registry.npmjs.org/jose/-/jose-%[2]s.tgz",
      "integrity": "sha512-jose%[2]s",
      "license": "MIT"
    },
    "node_modules/openid-client": {
      "version": "%[1]s",
      "resolved": "https://registry.npmjs.org/openid-client/-/openid-client-%[1]s.tgz",
      "integrity": "sha512-openid%[1]s",
      "license": "MIT",
      "dependencies": {
        "jose": "^4.15.0"
      }
    }
  }
}
`, openid, jose)
}

func manifest(openid, jose string) string {
	return fmt.Sprintf(`{
  "name": "app",
  "version": "1.0.0",
  "scripts": {
    "test": "jest"
  },
  "dependencies": {
    "jose": "^%s",
    "openid-client": "^%s"
  }
}
`, jose, openid)
}

func conflictingDependabotPR(t *testing.T, env *clampTestEnv, repoName string, num int, headSHA string) {
	t.Helper()
	ref := fmt.Sprintf("dependabot/npm_and_yarn/pr-%d", num)
	env.gh.prs[repoName] = append(env.gh.prs[repoName], makePR(num, dependabotLogin, repoName, repoName, ref, headSHA, "stale-base"))
	key := fmt.Sprintf("%s#%d", repoName, num)
	conflicting := false
	env.gh.mergeable[key] = &conflicting
	env.gh.prFiles[key] = []pullFile{{Filename: "package.json", Status: "modified"}, {Filename: "package-lock.json", Status: "modified"}}
	env.gh.prCommits[key] = []pullCommit{makePullCommit(headSHA, dependabotLogin, "Bot", "build(deps): bump openid-client from 6.8.8 to 6.8.9")}
}

func putFiles(env *clampTestEnv, repoName, sha, pkg, lock string) {
	env.gh.files[repoName+"@"+sha+":package.json"] = pkg
	env.gh.files[repoName+"@"+sha+":package-lock.json"] = lock
}

func TestClampDependabotMergesBaseIntoConflictingDependabotOnlyPR(t *testing.T) {
	env := newClampTestEnv(t, 20)
	const repoName = "mvdatacenter/app"
	env.gh.repos = []map[string]any{repo(repoName, false)}
	conflictingDependabotPR(t, env, repoName, 90, "dep-90")
	env.gh.compare[repoName] = [2]string{"main-tip", "fork-point"}
	putFiles(env, repoName, "fork-point", manifest("6.8.8", "4.15.0"), lockV3("6.8.8", "4.15.0"))
	putFiles(env, repoName, "dep-90", manifest("6.8.9", "4.15.0"), lockV3("6.8.9", "4.15.0"))
	putFiles(env, repoName, "main-tip", manifest("6.8.8", "4.15.9"), lockV3("6.8.8", "4.15.9"))

	if err := env.run.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(env.gh.refUpdates) != 1 {
		t.Fatalf("ref updates = %+v, want one merge commit", env.gh.refUpdates)
	}
	got := env.gh.refUpdates[0]
	if got.Force || got.Ref != "dependabot/npm_and_yarn/pr-90" || len(got.Parents) != 2 || got.Parents[0] != "dep-90" || got.Parents[1] != "main-tip" {
		t.Fatalf("update = %+v, want a non-force merge of main-tip into dep-90", got)
	}
	if !strings.HasPrefix(got.Msg, mergeCommitHeadline+"\n") || !strings.Contains(got.Msg, "[dependabot skip]") {
		t.Errorf("merge message %q lacks the headline or [dependabot skip]", got.Msg)
	}
	if want := manifest("6.8.9", "4.15.9"); got.Files["package.json"] != want {
		t.Errorf("merged package.json =\n%s\nwant\n%s", got.Files["package.json"], want)
	}
	if want := lockV3("6.8.9", "4.15.9"); got.Files["package-lock.json"] != want {
		t.Errorf("merged package-lock.json =\n%s\nwant\n%s", got.Files["package-lock.json"], want)
	}
	if c := env.gh.comments[repoName+"#90"]; len(c) != 0 {
		t.Errorf("got comments %v, want none", c)
	}
	if !isClampCommit(makePullCommit(got.SHA, "mark-of-alexandria[bot]", "Bot", got.Msg)) {
		t.Errorf("the merge commit is not one the next conflict's reset drops")
	}
}

func TestClampDependabotReportsConflictedDependabotPRAfterWaitDespiteComments(t *testing.T) {
	env := newClampTestEnv(t, 20)
	const repoName = "mvdatacenter/app"
	env.gh.repos = []map[string]any{repo(repoName, false)}
	old := time.Now().Add(-9 * 24 * time.Hour)
	for _, n := range []int{80, 81, 82} {
		sha := fmt.Sprintf("dep-%d", n)
		conflictingDependabotPR(t, env, repoName, n, sha)
		env.gh.prCommits[fmt.Sprintf("%s#%d", repoName, n)][0].Commit.Committer.Date = old
		putFiles(env, repoName, sha, manifest("6.8.9", "4.15.0"), lockV3("6.8.9", "4.15.0"))
	}
	env.gh.compare[repoName] = [2]string{"main-tip", "fork-point"}
	putFiles(env, repoName, "fork-point", manifest("6.8.8", "4.15.0"), lockV3("6.8.8", "4.15.0"))
	putFiles(env, repoName, "main-tip", manifest("6.8.10", "4.15.0"), lockV3("6.8.10", "4.15.0"))
	env.gh.events[repoName+"#81"] = []issueEvent{{Event: "head_ref_force_pushed", CreatedAt: time.Now().Add(-time.Hour)}}
	for i := range env.gh.prs[repoName] {
		env.gh.prs[repoName][i].UpdatedAt = time.Now()
	}

	err := env.run.run(context.Background())
	if err == nil || !strings.Contains(err.Error(), repoName+"#80") || !strings.Contains(err.Error(), repoName+"#82") || strings.Contains(err.Error(), "#81") {
		t.Fatalf("err = %v, want a pass failure naming #80 and #82 but not #81", err)
	}
	if len(env.gh.refUpdates) != 0 {
		t.Fatalf("ref updates = %+v, want none when the merge cannot settle the branch", env.gh.refUpdates)
	}
}

func TestMergeJSONFile(t *testing.T) {
	anc := lockV3("6.8.8", "4.15.0")
	out, err := mergeJSONFile(anc, lockV3("6.8.9", "4.15.0"), lockV3("6.8.8", "4.15.9"))
	if err != nil || out != lockV3("6.8.9", "4.15.9") {
		t.Fatalf("merge = %v\n%s", err, out)
	}

	_, err = mergeJSONFile(anc, lockV3("6.8.9", "4.15.0"), lockV3("6.8.10", "4.15.0"))
	if !errors.Is(err, errMergeUnresolved) {
		t.Fatalf("err = %v, want unresolved when both sides bumped the same package", err)
	}

	compact := strings.ReplaceAll(lockV3("6.8.8", "4.15.9"), "\n    ", "\n ")
	_, err = mergeJSONFile(anc, lockV3("6.8.9", "4.15.0"), compact)
	if !errors.Is(err, errMergeUnresolved) {
		t.Fatalf("err = %v, want unresolved when the base copy would be reformatted", err)
	}

	tabbed := "{\n\t\"b\": 1,\n\t\"d\": 1\n}"
	out, err = mergeJSONFile("{\n\t\"b\": 1\n}", "{\n\t\"a\": 0,\n\t\"b\": 1,\n\t\"c\": 2\n}", tabbed)
	if want := "{\n\t\"a\": 0,\n\t\"b\": 1,\n\t\"c\": 2,\n\t\"d\": 1\n}"; err != nil || out != want {
		t.Fatalf("merge = %v %q, want %q (head's added keys placed after their head predecessors)", err, out, want)
	}
}

func TestMergeRefusesLockfileMissingAnEntryHeadNeeds(t *testing.T) {
	withShared := func(openidDeps, rootDeps string, shared bool) string {
		s := `{
  "name": "app",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "app",
      "dependencies": {` + rootDeps + `
      }
    },
    "node_modules/openid-client": {
      "version": "6.8.8"` + openidDeps + `
    }`
		if shared {
			s += `,
    "node_modules/tslib": {
      "version": "2.6.0"
    }`
		}
		return s + "\n  }\n}\n"
	}
	ancestor := withShared("", `
        "openid-client": "^6.8.8",
        "tslib": "^2.6.0"`, true)
	head := withShared(`,
      "dependencies": {
        "tslib": "^2.6.0"
      }`, `
        "openid-client": "^6.8.8",
        "tslib": "^2.6.0"`, true)
	target := withShared("", `
        "openid-client": "^6.8.8"`, false)
	_, err := mergeDependencyFile("package-lock.json", ancestor, head, target)
	if !errors.Is(err, errMergeUnresolved) || !strings.Contains(err.Error(), "node_modules/openid-client needs tslib ^2.6.0, which has no entry") {
		t.Fatalf("err = %v, want unresolved naming tslib, which the base removed and the head newly needs", err)
	}
	if p := lockDependencyProblems(head); len(p) != 0 {
		t.Fatalf("head's own lockfile has problems %v", p)
	}

	majorBumped := strings.Replace(ancestor, `"version": "2.6.0"`, `"version": "3.0.0"`, 1)
	majorBumped = strings.Replace(majorBumped, `"tslib": "^2.6.0"`, `"tslib": "^3.0.0"`, 1)
	_, err = mergeDependencyFile("package-lock.json", ancestor, head, majorBumped)
	if !errors.Is(err, errMergeUnresolved) || !strings.Contains(err.Error(), "node_modules/openid-client needs tslib ^2.6.0, but node_modules/tslib is 3.0.0") {
		t.Fatalf("err = %v, want unresolved when the base moved the hoisted entry the head newly needs out of its range", err)
	}

	noPeers := func(lock string) string {
		return strings.Replace(lock, `"version": "6.8.8"`, `"version": "6.8.8",
      "peerDependencies": {
        "react": "^18.0.0"
      }`, 1)
	}
	minorBumped := strings.Replace(ancestor, `"version": "2.6.0"`, `"version": "2.7.0"`, 1)
	out, err := mergeDependencyFile("package-lock.json", noPeers(ancestor), noPeers(head), noPeers(minorBumped))
	if err != nil || !strings.Contains(out, `"version": "2.7.0"`) {
		t.Fatalf("merge = %v, want a merge despite a peer both sides already leave out", err)
	}
}

func TestMergeYarnLockFile(t *testing.T) {
	entry := func(name, sel, ver string, deps ...string) string {
		s := fmt.Sprintf("%s:\n  version %q\n  resolved \"https://registry.yarnpkg.com/%s/-/%s-%s.tgz\"\n  integrity sha512-%s%s\n", sel, ver, name, name, ver, name, ver)
		if len(deps) > 0 {
			s += "  dependencies:\n"
			for _, d := range deps {
				s += "    " + d + "\n"
			}
		}
		return s + "\n"
	}
	lock := func(openid, jose string) string {
		return strings.TrimSuffix("# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n"+
			entry("jose", "jose@^4.15.0", jose)+
			entry("openid-client", "openid-client@^"+openid, openid, `jose "^4.15.0"`), "\n")
	}
	out, err := mergeYarnLockFile(lock("6.8.8", "4.15.0"), lock("6.8.9", "4.15.0"), lock("6.8.8", "4.15.9"))
	if err != nil || out != lock("6.8.9", "4.15.9") {
		t.Fatalf("merge = %v\n%s\nwant\n%s", err, out, lock("6.8.9", "4.15.9"))
	}
	_, err = mergeYarnLockFile(lock("6.8.8", "4.15.0"), lock("6.8.9", "4.15.0"), lock("6.8.10", "4.15.0"))
	if !errors.Is(err, errMergeUnresolved) {
		t.Fatalf("err = %v, want unresolved when both sides relocked openid-client", err)
	}

	header := "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n"
	ancestorLock := strings.TrimSuffix(header+entry("jose", "jose@^4.15.0", "4.15.0")+entry("openid-client", "openid-client@^6.8.8", "6.8.8"), "\n")
	headLock := strings.TrimSuffix(header+entry("jose", "jose@^4.15.0", "4.15.0")+entry("openid-client", "openid-client@^6.8.8", "6.8.8", `jose "^4.15.0"`), "\n")
	targetLock := strings.TrimSuffix(header+entry("openid-client", "openid-client@^6.8.8", "6.8.8"), "\n")
	_, err = mergeYarnLockFile(ancestorLock, headLock, targetLock)
	if !errors.Is(err, errMergeUnresolved) || !strings.Contains(err.Error(), "jose@^4.15.0") {
		t.Fatalf("err = %v, want unresolved naming jose@^4.15.0, which the base removed and the head newly needs", err)
	}
}
