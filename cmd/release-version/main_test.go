package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"
)

// updaterTags is the tag filter an image updater rolling this image applies
// before it orders the tags it keeps as semantic versions.
var updaterTags = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

func TestNextRaisesThePatchOfTheHighestReleaseTag(t *testing.T) {
	for _, tc := range []struct {
		name string
		tags string
		want string
	}{
		{"no tags", "", "v0.1.0"},
		{"one tag", "v0.1.8\n", "v0.1.9"},
		{"numeric, not text, order", "v0.1.9\nv0.1.10\nv0.1.2\n", "v0.1.11"},
		{"minor and major outrank patch", "v0.9.40\nv1.0.3\nv0.10.1\n", "v1.0.4"},
		{"other tags skipped", "latest\nv0.2.0-rc1\nrelease-7\nv0.2\nv0.1.4\n", "v0.1.5"},
		{"surrounding space", "  v0.3.1  \n", "v0.3.2"},
		{"number past int skipped", "v99999999999999999999.0.0\nv0.4.0\n", "v0.4.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := next(strings.NewReader(tc.tags))
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("next(%q) = %s, want %s", tc.tags, got, tc.want)
			}
		})
	}
}

func TestNextReportsATagListItCannotRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		tags io.Reader
	}{
		{"read error", io.MultiReader(strings.NewReader("v0.1.8\n"), iotest.ErrReader(errors.New("pipe closed")))},
		{"line past the scanner limit", strings.NewReader("v0.1.8\n" + strings.Repeat("x", bufio.MaxScanTokenSize) + "\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := next(tc.tags)
			if err == nil {
				t.Fatalf("next = %s with no error, want an error and no version", got)
			}
			if got != "" {
				t.Fatalf("next = %s alongside %v, want no version", got, err)
			}
		})
	}
}

func TestEachPublishedVersionIsSelectedByTheUpdater(t *testing.T) {
	tags := "v0.1.7\nv0.1.8\nv0.1.9\n"
	previous := "v0.1.9"
	for range 3 {
		got, err := next(strings.NewReader(tags))
		if err != nil {
			t.Fatal(err)
		}
		if !updaterTags.MatchString(got) {
			t.Fatalf("%s does not pass the updater's tag filter", got)
		}
		if !parse(t, previous).less(parse(t, got)) {
			t.Fatalf("%s does not order above %s", got, previous)
		}
		tags += got + "\n"
		previous = got
	}
}

func TestTheReleaseWorkflowPublishesEachMergeToMain(t *testing.T) {
	raw, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(raw)
	for _, want := range []string{
		"on:\n  push:\n    branches: [main]\n",
		"go run ./cmd/release-version",
		"ref=refs/tags/$VERSION",
		"tags: ${{ env.IMAGE }}:${{ steps.version.outputs.version }}",
		"build-args: VERSION=${{ steps.version.outputs.version }}",
		"cosign sign --yes",
	} {
		if !strings.Contains(workflow, want) {
			t.Errorf("release.yml lacks %q", want)
		}
	}
	if strings.Contains(workflow, `tags: ["v*"]`) {
		t.Error("release.yml still waits for a pushed v* tag")
	}
}

func identityRegexp(t *testing.T, path string) *regexp.Regexp {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`--certificate-identity-regexp '([^']+)'`).FindAllStringSubmatch(string(raw), -1)
	if len(found) != 1 {
		t.Fatalf("%s has %d identity expressions, want 1", path, len(found))
	}
	return regexp.MustCompile(found[0][1])
}

func TestTheVerifyJobRefusesASignatureNotMadeByAMergeToMain(t *testing.T) {
	const workflow = "https://github.com/mvdatacenter/via-maris/.github/workflows/release.yml"
	verifyJob := identityRegexp(t, "../../.github/workflows/release.yml")
	readers := identityRegexp(t, "../../docs/configuration.md")
	for _, tc := range []struct {
		identity          string
		verifyJob, reader bool
	}{
		{workflow + "@refs/heads/main", true, true},
		{workflow + "@refs/tags/v0.1.9", false, true},
		{workflow + "@refs/heads/main-old", false, false},
		{workflow + "@refs/heads/feat/34", false, false},
		{workflow + "@refs/pull/35/merge", false, false},
		{"https://github.com/someone/via-maris/.github/workflows/release.yml@refs/heads/main", false, false},
	} {
		if got := verifyJob.MatchString(tc.identity); got != tc.verifyJob {
			t.Errorf("release.yml verify job accepts %s: %v, want %v", tc.identity, got, tc.verifyJob)
		}
		if got := readers.MatchString(tc.identity); got != tc.reader {
			t.Errorf("docs/configuration.md expression accepts %s: %v, want %v", tc.identity, got, tc.reader)
		}
	}
}

func parse(t *testing.T, tag string) version {
	t.Helper()
	v, ok := parseTag(tag)
	if !ok {
		t.Fatalf("%s is not a release tag", tag)
	}
	return v
}
