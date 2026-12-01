// Command release-version prints the tag the release workflow publishes next,
// as docs/configuration.md describes.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var releaseTag = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)

type version [3]int

func (v version) less(w version) bool {
	for i := range v {
		if v[i] != w[i] {
			return v[i] < w[i]
		}
	}
	return false
}

func (v version) String() string {
	return fmt.Sprintf("v%d.%d.%d", v[0], v[1], v[2])
}

func parseTag(tag string) (version, bool) {
	match := releaseTag.FindStringSubmatch(tag)
	if match == nil {
		return version{}, false
	}
	var v version
	for i := range v {
		n, err := strconv.Atoi(match[i+1])
		if err != nil {
			return version{}, false
		}
		v[i] = n
	}
	return v, true
}

func next(tags io.Reader) (string, error) {
	var highest version
	found := false
	scanner := bufio.NewScanner(tags)
	for scanner.Scan() {
		v, ok := parseTag(strings.TrimSpace(scanner.Text()))
		if !ok {
			continue
		}
		if !found || highest.less(v) {
			highest, found = v, true
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	if !found {
		return "v0.1.0", nil
	}
	highest[2]++
	return highest.String(), nil
}

func main() {
	v, err := next(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "release-version:", err)
		os.Exit(1)
	}
	fmt.Println(v)
}
