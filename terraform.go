package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type TerraformRelease struct {
	Address   string       `json:"address"`
	Module    string       `json:"module"`
	Version   string       `json:"version"`
	Published time.Time    `json:"published"`
	Archives  []PinnedFile `json:"archives"`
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
		if _, ok := parseSemver(p.Version); !ok || !providerVersion.MatchString(p.Version) || seen[key] {
			return fmt.Errorf("invalid or repeated Terraform release %q", key)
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
			if err != nil || !httpURL(a.URL) || link.Hostname() == "" || link.User != nil || link.Fragment != "" || link.RawQuery != "" {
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

func (p TerraformRelease) check(g *gateway, up *Upstream, ix *goIndex) verdict {
	when := p.Published
	v := "v" + p.Version
	if first, ok := ix.firstSeen(p.Module, v); ok && first.After(when) {
		when = first
	}
	return g.check(up, p.Module, v, when)
}

func (g *gateway) terraform(w http.ResponseWriter, r *http.Request, up *Upstream, ix *goIndex, rel string) {
	w.Header().Set("Cache-Control", "no-store")
	parts := strings.SplitN(rel, "/", 4)
	if len(parts) != 4 || r.URL.EscapedPath() != r.URL.Path {
		http.NotFound(w, r)
		return
	}
	address, tail := strings.Join(parts[:3], "/"), parts[3]
	if !g.goReady(w, r, up, ix, address) {
		return
	}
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
		vd := p.check(g, up, ix)
		if pin != nil && vd.Served {
			g.servePin(w, r, up, pin, p.Module, "v"+p.Version, vd)
			return
		}
		g.record(r, up, kind, p.Module, "v"+p.Version, vd)
		if !vd.Served {
			http.Error(w, refusal(address, p.Version, vd), http.StatusConflict)
			return
		}
		archives := map[string]terraformArchive{}
		for _, a := range p.Archives {
			archives[a.Name] = terraformArchive{p.archiveURL(a), []string{"zh:" + a.SHA256}}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"archives": archives})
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
	total := 0
	for _, p := range up.Terraform {
		if p.Address != address {
			continue
		}
		total++
		vd := p.check(g, up, ix)
		if vd.Served {
			versions[p.Version] = struct{}{}
		} else {
			g.record(r, up, "metadata", p.Module, "v"+p.Version, vd)
		}
	}
	if total == 0 {
		g.record(r, up, "missing", address, "", verdict{Reason: "unknown Terraform provider"})
		http.NotFound(w, r)
		return
	}
	g.record(r, up, "metadata", address, "", verdict{Served: true, Reason: fmt.Sprintf("%d of %d versions refused", total-len(versions), total)})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"versions": versions})
}
