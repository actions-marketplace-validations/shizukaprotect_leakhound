package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/shizukaprotect/hushhound/internal/expr"
)

// Placeholder stands for the secret in a Request.
const Placeholder = "{secret}"

// Request is the check of a custom rule: one HTTPS request that carries the secret, and conditions
// (package expr) over the answer, which know status, body and json("field").
type Request struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	// Live is true for an answer to a working secret, Rejected for one to a dead secret. If
	// neither is, the outcome is unknown.
	Live     string `json:"live"`
	Rejected string `json:"rejected"`

	host           string
	live, rejected *expr.Expr
}

// Compile checks the request, so a mistake shows up when the config is loaded and not as a key
// that is never checked.
func (r *Request) Compile() error {
	switch r.Method {
	case "":
		r.Method = http.MethodGet
	case http.MethodGet, http.MethodPost:
	default:
		return fmt.Errorf("method must be GET or POST, not %q", r.Method)
	}
	if r.Body != "" && r.Method != http.MethodPost {
		return errors.New("only a POST request has a body")
	}
	// The secret may be part of the path or the query but must not choose the server.
	u, err := url.Parse(strings.ReplaceAll(r.URL, Placeholder, "x"))
	if err != nil {
		return errors.New("url is not a URL")
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("url must start with https:// and a host, without a user name")
	}
	if at := strings.Index(r.URL, Placeholder); at >= 0 && at < len("https://")+len(u.Host) {
		return fmt.Errorf("%s cannot be part of the host", Placeholder)
	}
	r.host = u.Host
	// A fragment (after #) is never sent to the server, so a secret written only
	// there would not be carried by the request at all.
	sent := r.URL
	if i := strings.Index(sent, "#"); i >= 0 {
		sent = sent[:i]
	}
	used := strings.Contains(sent+r.Body, Placeholder)
	for name, value := range r.Headers {
		if !headerName(name) || strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("%q is not a header", name)
		}
		if strings.EqualFold(name, "Host") {
			return errors.New("the Host header comes from the url")
		}
		used = used || strings.Contains(value, Placeholder)
	}
	if !used {
		if strings.Contains(r.URL, Placeholder) {
			return fmt.Errorf("%s in the fragment of the url (after #) is never sent to the server; write it in the path, the query, a header or the body", Placeholder)
		}
		return fmt.Errorf("the request does not carry the secret: write %s where it goes", Placeholder)
	}
	if r.Live == "" {
		return errors.New(`"live" is missing: the condition for a working secret`)
	}
	vars := map[string]expr.Type{"status": expr.Number, expr.BodyVar: expr.String}
	if r.live, err = expr.Compile(r.Live, vars); err != nil {
		return fmt.Errorf("live: %w", err)
	}
	rejected := r.Rejected
	if rejected == "" {
		rejected = "status == 401 || status == 403"
	}
	if r.rejected, err = expr.Compile(rejected, vars); err != nil {
		return fmt.Errorf("rejected: %w", err)
	}
	return nil
}

func headerName(s string) bool {
	for _, c := range []byte(s) {
		if c <= ' ' || c >= 0x7f || strings.IndexByte("()<>@,;:\\\"/[]?={}", c) >= 0 {
			return false
		}
	}
	return s != ""
}

// escapeURL percent-encodes everything but letters, digits and "-._~", so a secret cannot add a
// path segment, a query field or a fragment.
func escapeURL(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// escapeJSON escapes a secret for use inside a JSON string.
func escapeJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

func (v *Verifier) custom(ctx context.Context, r *Request, key string) Result {
	unknown := func(detail string) Result { return Result{Status: Unknown, Host: r.host, Detail: detail} }
	if r.live == nil {
		return unknown("the check was not compiled")
	}
	if key == "." || key == ".." {
		return unknown("not a key") // would change the path
	}
	var body io.Reader
	isJSON := json.Valid([]byte(strings.ReplaceAll(r.Body, Placeholder, "x")))
	if r.Body != "" {
		escape := escapeURL // a form
		if isJSON {
			escape = escapeJSON
		}
		body = strings.NewReader(strings.ReplaceAll(r.Body, Placeholder, escape(key)))
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, strings.ReplaceAll(r.URL, Placeholder, escapeURL(key)), body)
	if err != nil {
		return unknown("the request could not be built")
	}
	if r.Body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if isJSON {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	req.Header.Set("User-Agent", v.UserAgent)
	for name, value := range r.Headers {
		req.Header.Set(name, strings.ReplaceAll(value, Placeholder, key))
	}
	resp, err := v.Client.Do(req)
	if err != nil {
		return unknown("request failed")
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	answer := expr.Vars{"status": float64(resp.StatusCode), expr.BodyVar: string(b)}
	detail := fmt.Sprintf("HTTP %d", resp.StatusCode)
	switch live, rejected := r.live.Eval(answer), r.rejected.Eval(answer); {
	case live && rejected:
		return unknown(detail + ": both conditions are true")
	case live:
		return Result{Status: Live, Host: r.host, Detail: detail}
	case rejected:
		return Result{Status: Rejected, Host: r.host, Detail: detail}
	}
	return unknown(detail)
}
