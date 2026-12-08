package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path"
	"sort"
	"strings"
)

// Why the clamp relocks a base branch through a pull request of its own:
// docs/configuration.md, "Clamping Dependabot lockfiles", the paragraph after the steps.

const baseClampBranchPrefix = "via-maris/relock/"

func baseClampBranch(base string) string { return baseClampBranchPrefix + base }

type baseClampResult struct {
	wrote     bool
	action    string
	unhandled string
}

func clampBaseBranches(repo repository, prs []pullRequest) []string {
	seen := map[string]bool{}
	var out []string
	add := func(b string) {
		if b != "" && !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	add(repo.DefaultBranch)
	var others []string
	for _, pr := range prs {
		if eligibleDependabotPR(pr) && !seen[pr.Base.Ref] {
			others = append(others, pr.Base.Ref)
		}
	}
	sort.Strings(others)
	for _, b := range others {
		add(b)
	}
	return out
}

func (r *clampRun) clampBaseBranch(ctx context.Context, fullName, branch string, prs []pullRequest) (baseClampResult, error) {
	where := fullName + "@" + branch
	tip, err := r.gh.branchTip(ctx, fullName, branch)
	if errors.Is(err, os.ErrNotExist) {
		log.Printf("clamp-dependabot: %s: skipped: branch has no commit to read", where)
		return baseClampResult{action: "skipped"}, nil
	}
	if err != nil {
		return baseClampResult{}, err
	}
	lockPaths, err := r.gh.npmLockfilePaths(ctx, fullName, tip)
	if errors.Is(err, errTreeTruncated) {
		log.Printf("clamp-dependabot: %s: %v at %s, its lockfiles are unchecked", where, err, tip)
		return baseClampResult{action: "skipped", unhandled: where + " (" + err.Error() + ")"}, nil
	}
	if err != nil {
		return baseClampResult{}, err
	}

	updates := map[string]string{}
	var clamped, blocking []string
	for _, lp := range lockPaths {
		pkgPath := path.Join(path.Dir(lp), "package.json")
		pkgBytes, err := r.gh.fileContent(ctx, fullName, pkgPath, tip)
		if errors.Is(err, os.ErrNotExist) {
			log.Printf("clamp-dependabot: %s: %s: skipped: no %s beside it", where, lp, pkgPath)
			continue
		}
		if err != nil {
			return baseClampResult{}, err
		}
		lock, err := r.gh.fileContent(ctx, fullName, lp, tip)
		if err != nil {
			return baseClampResult{}, err
		}
		var (
			newLock          string
			changed          bool
			fileClamped, blk []string
		)
		switch path.Base(lp) {
		case "yarn.lock":
			newLock, changed, fileClamped, blk, _, err = clampYarnLockDetailed(ctx, r.verdicts, string(pkgBytes), string(lock), string(lock))
		case "package-lock.json":
			newLock, changed, fileClamped, blk, _, err = clampPackageLockDetailed(ctx, r.verdicts, string(pkgBytes), string(lock), string(lock))
		}
		if errors.Is(err, errUnsupportedLockfile) {
			log.Printf("clamp-dependabot: %s: %s: skipped: %v", where, lp, err)
			continue
		}
		if err != nil {
			return baseClampResult{}, fmt.Errorf("%s (%s): %w", where, lp, err)
		}
		for _, b := range blk {
			blocking = append(blocking, lp+": "+b)
		}
		for _, c := range fileClamped {
			clamped = append(clamped, lp+": "+c)
		}
		if changed {
			updates[lp] = newLock
		}
	}

	if len(blocking) > 0 {
		log.Printf("clamp-dependabot: %s: locks held versions no served release replaces: %s", where, strings.Join(blocking, "; "))
		return baseClampResult{action: "skipped", unhandled: where + " (" + strings.Join(blocking, "; ") + ")"}, nil
	}
	if len(updates) == 0 {
		return baseClampResult{action: "skipped"}, nil
	}

	head := baseClampBranch(branch)
	var open *pullRequest
	for i := range prs {
		pr := &prs[i]
		if pr.Head.Ref == head && pr.Base.Ref == branch && pr.Head.Repo != nil && strings.EqualFold(pr.Head.Repo.FullName, fullName) {
			open = pr
			break
		}
	}
	if open != nil {
		current, err := r.relockCurrent(ctx, fullName, branch, tip, *open, updates)
		if err != nil {
			return baseClampResult{}, err
		}
		if current {
			log.Printf("clamp-dependabot: %s: skipped: relock pull request #%d already carries %s", where, open.Number, strings.Join(clamped, "; "))
			return baseClampResult{action: "skipped"}, nil
		}
	}

	sha, err := r.gh.createCommit(ctx, fullName, tip, []string{tip}, formatBaseClampCommitMessage(branch, clamped), updates)
	if err != nil {
		return baseClampResult{}, err
	}
	if open != nil {
		if err := r.gh.updateRef(ctx, fullName, head, sha, true); err != nil {
			return baseClampResult{}, err
		}
		log.Printf("clamp-dependabot: %s: rebuilt relock pull request #%d on %s as %s", where, open.Number, tip, sha)
		return baseClampResult{wrote: true, action: "committed"}, nil
	}
	err = r.gh.createBranch(ctx, fullName, head, sha)
	if errors.Is(err, errRefExists) {
		err = r.gh.updateRef(ctx, fullName, head, sha, true)
	}
	if err != nil {
		return baseClampResult{}, err
	}
	pr, err := r.gh.createPullRequest(ctx, fullName, head, branch, baseClampTitle(branch), formatBaseClampBody(branch, clamped))
	if err != nil {
		return baseClampResult{}, err
	}
	log.Printf("clamp-dependabot: %s: opened relock pull request #%d (%s)", where, pr.Number, strings.Join(clamped, "; "))
	return baseClampResult{wrote: true, action: "committed"}, nil
}

func (r *clampRun) relockCurrent(ctx context.Context, fullName, branch, tip string, pr pullRequest, updates map[string]string) (bool, error) {
	baseTip, mergeBase, err := r.gh.compareToBase(ctx, fullName, branch, pr.Head.SHA)
	if err != nil {
		return false, err
	}
	if baseTip != tip || mergeBase != tip {
		return false, nil
	}
	for p, want := range updates {
		got, err := r.gh.fileContent(ctx, fullName, p, pr.Head.SHA)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if string(got) != want {
			return false, nil
		}
	}
	return true, nil
}

func baseClampTitle(branch string) string {
	return fmt.Sprintf("fix(deps): relock npm versions via-maris holds on %s to served releases", branch)
}

func formatBaseClampCommitMessage(branch string, clamped []string) string {
	var b strings.Builder
	b.WriteString(baseClampTitle(branch) + "\n\n")
	b.WriteString("Relocked lockfile entries refused by via-maris:\n")
	for _, line := range clamped {
		b.WriteString("- " + line + "\n")
	}
	return b.String()
}

func formatBaseClampBody(branch string, clamped []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "`%s` locks versions the `via-maris` package gateway refuses, so a frozen install on it, and on every pull request built on it, fails with 403 Forbidden. ", branch)
	b.WriteString("This pull request relocks each one to the highest release the gateway serves that still satisfies every range requiring it:\n\n")
	for _, line := range clamped {
		b.WriteString("- " + line + "\n")
	}
	b.WriteString("\n`via-maris clamp-dependabot` opened it and rebuilds it on the branch's tip while it stays open.\n")
	return b.String()
}
