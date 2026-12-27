package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/pem"
	"fmt"
	goversion "go/version"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTerraformInit(t *testing.T) {
	bin := os.Getenv("VIA_MARIS_TERRAFORM")
	if bin == "" {
		t.Skip("set VIA_MARIS_TERRAFORM to the Terraform executable")
	}
	bin, err := exec.LookPath(bin)
	if err != nil {
		t.Fatal(err)
	}
	bin, err = filepath.Abs(bin)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		info, err := buildinfo.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		if goversion.Compare(info.GoVersion, "go1.27") < 0 {
			t.Fatalf("%s uses %s on %s. Run on Linux or use Terraform built with Go 1.27 or later to trust the test CA", bin, info.GoVersion, runtime.GOOS)
		}
	}
	var downloads atomic.Int32
	body := providerZip(t)
	env := terraformEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads.Add(1)
		w.Write(body)
	}), runtime.GOOS+"_"+runtime.GOARCH)
	mirror := httptest.NewTLSServer(env.g.handler())
	defer mirror.Close()
	dir := t.TempDir()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mirror.Certificate().Raw})
	ca := writeFile(t, dir, "mirror.pem", string(cert))
	cfg := writeFile(t, dir, "terraform.rc", fmt.Sprintf(`provider_installation {
  network_mirror { url = "%s/go/terraform/" }
}`, mirror.URL))
	writeFile(t, dir, "main.tf", `terraform {
  required_providers {
    cloud = { source = "example/cloud" }
  }
}`)
	init := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"init", "-no-color", "-input=false", "-backend=false"}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "TF_CLI_CONFIG_FILE=" + cfg, "SSL_CERT_FILE=" + ca, "CHECKPOINT_DISABLE=1",
			"SSL_CERT_DIR=" + t.TempDir(), "GODEBUG=x509sslcertoverrideplatform=1",
			"TF_DATA_DIR=" + t.TempDir(), "HTTPS_PROXY=http://127.0.0.1:1", "GOMAXPROCS=8"}
		return cmd.CombinedOutput()
	}
	lock := func() []byte {
		data, err := os.ReadFile(filepath.Join(dir, ".terraform.lock.hcl"))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if out, err := init(); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	first := lock()
	wantContains(t, string(first), providerAddress, `"1.0.0"`, "h1:")
	if out, err := init("-lockfile=readonly"); err != nil || !bytes.Equal(lock(), first) || downloads.Load() != 2 {
		t.Fatalf("locked init: %v, %d downloads\n%s", err, downloads.Load(), out)
	}
	env.osv.set(t, "Go", osvJSON("MAL-relisted", "Go", providerModule, []string{"v1.0.0", "v1.2.0"}))
	env.loadAdvisories()
	if out, err := init("-lockfile=readonly"); err == nil || !strings.Contains(string(out), "example/cloud") || strings.Contains(string(out), "credentials") || downloads.Load() != 2 {
		t.Fatalf("revoked version: %v, %d downloads\n%s", err, downloads.Load(), out)
	}
}
