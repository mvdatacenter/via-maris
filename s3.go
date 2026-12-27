package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

type objectStore struct {
	endpoint, region, bucket string
	accessKey, secretKey     string
	client                   *http.Client
}

func newObjectStore(s Store, client *http.Client) *objectStore {
	return &objectStore{
		endpoint:  s.Endpoint,
		region:    s.Region,
		bucket:    s.Bucket,
		accessKey: os.Getenv(s.AccessKeyIDEnv),
		secretKey: os.Getenv(s.SecretAccessKeyEnv),
		client:    client,
	}
}

func (s *objectStore) objectURL(key string) string {
	return s.endpoint + "/" + s3Escape(s.bucket) + "/" + s3Escape(key)
}

var (
	errNoObject      = errors.New("no such object")
	errObjectChanged = errors.New("the object changed since it was read")
)

func (s *objectStore) get(ctx context.Context, key string) (io.ReadCloser, error) {
	body, _, err := s.getTagged(ctx, key)
	return body, err
}

func (s *objectStore) getTagged(ctx context.Context, key string) (io.ReadCloser, string, error) {
	body, header, err := s.getWithHeader(ctx, key)
	return body, header.Get("ETag"), err
}

func (s *objectStore) getWithHeader(ctx context.Context, key string) (io.ReadCloser, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.objectURL(key), nil)
	if err != nil {
		return nil, nil, err
	}
	s.sign(req, emptySHA256, time.Now())
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		err := fmt.Errorf("GET %s/%s: %s %s", s.bucket, key, resp.Status, strings.TrimSpace(string(body)))
		if resp.StatusCode == http.StatusNotFound {
			err = fmt.Errorf("%w: %w", errNoObject, err)
		}
		return nil, nil, err
	}
	return resp.Body, resp.Header, nil
}

func (s *objectStore) put(ctx context.Context, key, contentType string, body []byte) error {
	return s.putIf(ctx, key, contentType, body, "", "")
}

func (s *objectStore) putIf(ctx context.Context, key, contentType string, body []byte, condition, value string) error {
	header := http.Header{}
	if condition != "" {
		header.Set(condition, value)
	}
	return s.putWithHeader(ctx, key, contentType, body, header)
}

func (s *objectStore) putWithHeader(ctx context.Context, key, contentType string, body []byte, header http.Header) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, s.objectURL(key), bytes.NewReader(body))
	if err != nil {
		return err
	}
	maps.Copy(req.Header, header)
	req.Header.Set("Content-Type", contentType)
	sum := sha256.Sum256(body)
	s.sign(req, hex.EncodeToString(sum[:]), time.Now())
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusPreconditionFailed {
		return fmt.Errorf("PUT %s/%s: %w", s.bucket, key, errObjectChanged)
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("PUT %s/%s: %s %s", s.bucket, key, resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (s *objectStore) list(ctx context.Context, prefix, startAfter string) ([]string, error) {
	var keys []string
	token := ""
	for {
		// The signature covers the query as written, so it is written in
		// the canonical order: parameters sorted, values fully escaped.
		q := []string{}
		if token != "" {
			q = append(q, "continuation-token="+s3QueryEscape(token))
		}
		q = append(q, "list-type=2", "prefix="+s3QueryEscape(prefix))
		if startAfter != "" {
			q = append(q, "start-after="+s3QueryEscape(startAfter))
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoint+"/"+s3Escape(s.bucket)+"?"+strings.Join(q, "&"), nil)
		if err != nil {
			return nil, err
		}
		s.sign(req, emptySHA256, time.Now())
		resp, err := s.client.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("LIST %s/%s: %s %s", s.bucket, prefix, resp.Status, strings.TrimSpace(string(body[:min(len(body), 512)])))
		}
		var page struct {
			Contents []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("LIST %s/%s: %w", s.bucket, prefix, err)
		}
		for _, c := range page.Contents {
			keys = append(keys, c.Key)
		}
		if !page.IsTruncated {
			return keys, nil
		}
		if page.NextContinuationToken == "" {
			return nil, fmt.Errorf("LIST %s/%s: truncated with no continuation token", s.bucket, prefix)
		}
		token = page.NextContinuationToken
	}
}

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func (s *objectStore) sign(req *http.Request, payloadHash string, t time.Time) {
	stamp := t.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	headers := map[string]string{"host": req.URL.Host}
	for name, vs := range req.Header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-amz-") || lower == "range" || lower == "content-type" {
			headers[lower] = strings.TrimSpace(strings.Join(vs, ","))
		}
	}
	names := make([]string, 0, len(headers))
	for n := range headers {
		names = append(names, n)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, n := range names {
		canonHeaders.WriteString(n + ":" + headers[n] + "\n")
	}
	signed := strings.Join(names, ";")

	canonical := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.RawQuery,
		canonHeaders.String(),
		signed,
		payloadHash,
	}, "\n")
	scope := day + "/" + s.region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + sha256Hex(canonical)

	key := hmacSHA256([]byte("AWS4"+s.secretKey), day)
	for _, part := range []string{s.region, "s3", "aws4_request"} {
		key = hmacSHA256(key, part)
	}
	sig := hex.EncodeToString(hmacSHA256(key, toSign))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.accessKey, scope, signed, sig))
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func s3Escape(key string) string { return uriEscape(key, "-_.~/") }

func s3QueryEscape(v string) string { return uriEscape(v, "-_.~") }

func uriEscape(key, keep string) string {
	var b strings.Builder
	for i := 0; i < len(key); i++ {
		c := key[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || strings.IndexByte(keep, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}
