package acme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/stuinx/den/internal/ddns"
)

type cloudflare struct {
	base  string
	token string
	http  *http.Client
}

var cfID = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func newCloudflare(req IssueRequest) (*cloudflare, error) {
	token := strings.TrimSpace(req.CFToken)
	if token == "" && req.TokenFile != "" {
		var err error
		token, err = ddns.ReadToken(req.TokenFile)
		if err != nil {
			return nil, errors.New("Cloudflare token requires a readable 0600 token file")
		}
	}
	if len(token) > 4096 || !cfID.MatchString(token) {
		return nil, errors.New("invalid or missing Cloudflare token")
	}
	base := strings.TrimRight(req.CFBaseURL, "/")
	if base == "" {
		base = "https://api.cloudflare.com/client/v4"
	}
	if !allowedURL(base) || strings.Contains(base, "?") {
		return nil, errors.New("invalid Cloudflare API endpoint")
	}
	return &cloudflare{base: base, token: token, http: protectedClient(req.HTTPClient)}, nil
}

func (c *cloudflare) zone(ctx context.Context, name string) (string, error) {
	for strings.Contains(name, ".") {
		var zones []struct{ ID, Name string }
		if err := c.api(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(name), nil, &zones); err != nil {
			return "", err
		}
		id := ""
		for _, zone := range zones {
			if strings.EqualFold(zone.Name, name) {
				if id != "" || !cfID.MatchString(zone.ID) {
					return "", errors.New("invalid or ambiguous Cloudflare zone")
				}
				id = zone.ID
			}
		}
		if id != "" {
			return id, nil
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return "", errors.New("Cloudflare zone not found")
}

func (c *cloudflare) createTXT(ctx context.Context, zone, name, value string) (string, error) {
	var record struct{ ID string }
	body := struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Content string `json:"content"`
		TTL     int    `json:"ttl"`
	}{"TXT", name, value, 60}
	if err := c.api(ctx, http.MethodPost, "/zones/"+zone+"/dns_records", body, &record); err != nil {
		return "", err
	}
	if !cfID.MatchString(record.ID) {
		return "", errors.New("Cloudflare did not return a valid TXT record ID")
	}
	return record.ID, nil
}

func (c *cloudflare) deleteTXT(ctx context.Context, zone, id string) error {
	if err := c.api(ctx, http.MethodDelete, "/zones/"+zone+"/dns_records/"+id, nil, nil); err != nil {
		return fmt.Errorf("Cloudflare TXT cleanup failed: %w", err)
	}
	return nil
}

func (c *cloudflare) api(ctx context.Context, method, path string, input, output any) error {
	var body []byte
	if input != nil {
		var err error
		body, err = json.Marshal(input)
		if err != nil {
			return errors.New("cannot encode Cloudflare request")
		}
	}
	reply, _, status, err := request(ctx, c.http, method, c.base+path, "application/json", body, c.token, "Cloudflare DNS")
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("Cloudflare DNS request failed (HTTP %d)", status)
	}
	var envelope struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
	}
	if json.Unmarshal(reply, &envelope) != nil || !envelope.Success {
		return errors.New("Cloudflare rejected DNS operation")
	}
	if output != nil && json.Unmarshal(envelope.Result, output) != nil {
		return errors.New("invalid Cloudflare DNS result")
	}
	return nil
}
