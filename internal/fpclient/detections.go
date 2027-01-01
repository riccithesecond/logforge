package fpclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/riccithesecond/logforge/internal/detection"
)

const (
	rulesPageSize = 500 // the server's maximum
	maxRulePages  = 20
)

// FetchDetections returns every detection rule, following pagination.
func (c *Client) FetchDetections(ctx context.Context) ([]detection.Rule, error) {
	var all []detection.Rule
	for page := 1; page <= maxRulePages; page++ {
		q := url.Values{"page": {strconv.Itoa(page)}, "page_size": {strconv.Itoa(rulesPageSize)}}
		var batch []detection.Rule
		if err := c.callJSON(ctx, "detections", http.MethodGet, c.endpoint("/detections/", q), &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < rulesPageSize {
			return all, nil
		}
	}
	return nil, errors.New("fried-plantains has more detection rules than logforge can list")
}

// TestDetection runs one rule against stored data and returns its match count.
func (c *Client) TestDetection(ctx context.Context, id string) (int, error) {
	if !detection.ValidID(id) {
		return 0, errors.New("invalid detection rule id")
	}
	var out struct {
		MatchCount *int `json:"match_count"`
	}
	if err := c.callJSON(ctx, "detection test", http.MethodPost, c.endpoint("/detections/"+id+"/test", nil), &out); err != nil {
		return 0, err
	}
	if out.MatchCount == nil {
		return 0, errors.New("fried-plantains detection test: response had no match_count")
	}
	return *out.MatchCount, nil
}

func (c *Client) callJSON(ctx context.Context, op, method, endpoint string, dst any) error {
	resp, err := c.doAuthed(ctx, op, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, method, endpoint, nil)
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusError(op, resp)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBody)).Decode(dst); err != nil {
		return errors.New("fried-plantains " + op + ": unreadable response")
	}
	return nil
}
