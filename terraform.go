package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TerraformRelease struct {
	Address       string       `json:"address"`
	Module        string       `json:"module"`
	ModuleVersion string       `json:"moduleVersion"`
	Version       string       `json:"version"`
	Published     time.Time    `json:"published"`
	Archives      []PinnedFile `json:"archives"`
}

var (
	providerPart       = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	providerVersion    = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	providerPlatform   = regexp.MustCompile(`^[a-z0-9]+_[a-z0-9]+$`)
	providerModulePath = regexp.MustCompile(`^[a-z0-9.-]+(/[A-Za-z0-9_-][A-Za-z0-9._-]*)+$`)
)

func (u *Upstream) validateTerraform() error {
	if u.Terraform == nil {
		return nil
	}
	if u.Ecosystem != "Go" || len(u.Terraform) == 0 {
		return fmt.Errorf("terraform needs a Go upstream and at least one provider release")
	}
	seen := map[string]bool{}
	for _, p := range u.Terraform {
		parts := strings.Split(p.Address, "/")
		if len(parts) != 3 || !hostName.MatchString(parts[0]) || !providerPart.MatchString(parts[1]) || !providerPart.MatchString(parts[2]) {
			return fmt.Errorf("terraform address %q must be hostname/namespace/type", p.Address)
		}
		host, _, _ := strings.Cut(p.Module, "/")
		if !hostName.MatchString(host) || !providerModulePath.MatchString(p.Module) || strings.Contains(p.Module, "..") {
			return fmt.Errorf("terraform provider %s needs its Go module path", p.Address)
		}
		key := p.Address + "@" + p.Version
		v, ok := parseSemver(p.Version)
		if !ok || !providerVersion.MatchString(p.Version) || seen[key] {
			return fmt.Errorf("invalid or repeated Terraform release %q", key)
		}
		tag := "v" + p.Version
		if p.ModuleVersion != tag && !(v.nums[0] >= 2 && p.ModuleVersion == tag+"+incompatible") {
			return fmt.Errorf("%s needs the matching Go moduleVersion for tag %s", key, tag)
		}
		seen[key] = true
		if p.Published.IsZero() || len(p.Archives) == 0 {
			return fmt.Errorf("%s needs a publication time and at least one archive", key)
		}
		platforms := map[string]bool{}
		for _, a := range p.Archives {
			if !providerPlatform.MatchString(a.Name) || platforms[a.Name] {
				return fmt.Errorf("%s has invalid or repeated platform %q", key, a.Name)
			}
			platforms[a.Name] = true
			link, err := url.Parse(a.URL)
			if err != nil || !httpURL(a.URL) || link.Hostname() == "" || link.User != nil || strings.ContainsAny(a.URL, "?#") {
				return fmt.Errorf("%s %s needs an http(s) archive URL without credentials, a query or a fragment", key, a.Name)
			}
			if !hexDigest.MatchString(a.SHA256) || a.AllowWebProxy {
				return fmt.Errorf("%s %s needs a lower-case hex sha256 with allowWebProxy off", key, a.Name)
			}
		}
	}
	return nil
}

type terraformArchive struct {
	URL    string   `json:"url"`
	Hashes []string `json:"hashes"`
}

type terraformMetadata struct {
	Versions map[string]struct{}         `json:"versions,omitzero"`
	Archives map[string]terraformArchive `json:"archives,omitzero"`
}

func (p TerraformRelease) indexDates(ix *goIndex) (time.Time, bool) {
	tag := strings.TrimSuffix(p.ModuleVersion, "+incompatible")
	plain, hasPlain := ix.firstSeen(p.Module, tag)
	legacy, hasLegacy := ix.firstSeen(p.Module, tag+"+incompatible")
	if legacy.After(plain) {
		plain = legacy
	}
	return plain, hasPlain && hasLegacy
}

func (p TerraformRelease) check(g *gateway, up *Upstream, ix *goIndex, refresh func() error) (verdict, int) {
	if why := g.goUnavailable(ix); why != "" {
		return verdict{Reason: why}, http.StatusServiceUnavailable
	}
	first, complete := p.indexDates(ix)
	if !complete {
		if err := refresh(); err != nil {
			return verdict{Reason: "could not refresh the Go index: " + err.Error()}, http.StatusServiceUnavailable
		}
		first, _ = p.indexDates(ix)
	}
	when := p.Published
	if first.After(when) {
		when = first
	}
	vd := g.check(up, p.Module, p.ModuleVersion, when)
	if why := g.goUnavailable(ix); why != "" {
		return verdict{Reason: why, Published: when}, http.StatusServiceUnavailable
	}
	if !vd.Served {
		return vd, http.StatusConflict
	}
	return vd, http.StatusOK
}

func (g *gateway) terraform(w http.ResponseWriter, r *http.Request, up *Upstream, ix *goIndex, rel string) {
	w.Header().Set("Cache-Control", "no-store")
	parts := strings.SplitN(rel, "/", 4)
	if len(parts) != 4 || r.URL.EscapedPath() != r.URL.Path {
		http.NotFound(w, r)
		return
	}
	address, tail := strings.Join(parts[:3], "/"), parts[3]
	if tail == "index.json" {
		g.terraformIndex(w, r, up, ix, address)
		return
	}
	for _, p := range up.Terraform {
		if p.Address != address {
			continue
		}
		kind := "metadata"
		var pin *PinnedFile
		if tail != p.Version+".json" {
			for _, a := range p.Archives {
				if tail == p.archiveURL(a) {
					pin, kind = &a, "artifact"
					break
				}
			}
			if pin == nil {
				continue
			}
		}
		vd, status := p.check(g, up, ix, func() error { return ix.read(r.Context()) })
		if pin != nil && vd.Served {
			g.servePin(w, r, up, pin, p.Module, p.ModuleVersion, vd)
			return
		}
		if !vd.Served {
			g.record(r, up, kind, p.Module, p.ModuleVersion, vd)
			http.Error(w, refusal(address, p.Version, vd), status)
			return
		}
		archives := map[string]terraformArchive{}
		for _, a := range p.Archives {
			archives[a.Name] = terraformArchive{p.archiveURL(a), []string{"zh:" + a.SHA256}}
		}
		g.sendTerraform(w, r, up, p.Module, p.ModuleVersion, vd, terraformMetadata{Archives: archives})
		return
	}
	g.record(r, up, "missing", address, "", verdict{Reason: "no matching Terraform release or platform"})
	http.NotFound(w, r)
}

func (p TerraformRelease) archiveURL(a PinnedFile) string {
	return p.Version + "/" + a.Name + ".zip"
}

func (g *gateway) terraformIndex(w http.ResponseWriter, r *http.Request, up *Upstream, ix *goIndex, address string) {
	versions := map[string]struct{}{}
	refresh := sync.OnceValue(func() error { return ix.read(r.Context()) })
	total := 0
	for _, p := range up.Terraform {
		if p.Address != address {
			continue
		}
		total++
		vd, status := p.check(g, up, ix, refresh)
		if vd.Served {
			versions[p.Version] = struct{}{}
		} else {
			g.record(r, up, "metadata", p.Module, p.ModuleVersion, vd)
			if status == http.StatusServiceUnavailable {
				http.Error(w, refusal(address, p.Version, vd), status)
				return
			}
		}
	}
	if total == 0 {
		g.record(r, up, "missing", address, "", verdict{Reason: "unknown Terraform provider"})
		http.NotFound(w, r)
		return
	}
	vd := verdict{Served: true, Reason: fmt.Sprintf("%d of %d versions refused", total-len(versions), total)}
	g.sendTerraform(w, r, up, address, "", vd, terraformMetadata{Versions: versions})
}

func (g *gateway) sendTerraform(w http.ResponseWriter, r *http.Request, up *Upstream, pkg, ver string, vd verdict, response terraformMetadata) {
	w.Header().Set("Content-Type", "application/json")
	dst := io.MultiWriter(w)
	var head bytes.Buffer
	if r.Method == http.MethodHead {
		dst = &head
	}
	if err := json.NewEncoder(dst).Encode(response); err != nil {
		vd.Served, vd.Reason = false, "write Terraform metadata to client: "+err.Error()
	} else if r.Method == http.MethodHead {
		w.Header().Set("Content-Length", strconv.Itoa(head.Len()))
	}
	g.record(r, up, "metadata", pkg, ver, vd)
}
