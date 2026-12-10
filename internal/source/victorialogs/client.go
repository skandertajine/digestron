package victorialogs

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/skandertajine/digestron/internal/config"
	"github.com/skandertajine/digestron/internal/httpx"
)

// maxLine caps one JSON line of a response. A longer entry (a multi-megabyte
// stack dump) is skipped and counted, never buffered whole.
const maxLine = 256 << 10

type client struct {
	url      string
	username string
	password config.Secret
	bearer   config.Secret
}

// query runs a LogsQL query against /select/logsql/query and calls fn for
// every row as it arrives, so memory stays one line deep whatever the result
// size. fn returning false stops the read and closes the connection. Rows
// longer than maxLine are skipped and counted in skipped.
func (c *client) query(ctx context.Context, logsql string, fn func(row) bool) (skipped int, err error) {
	form := url.Values{"query": {logsql}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+"/select/logsql/query",
		strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c.auth(req)

	resp, err := httpx.Do(req, 2)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("victorialogs: %s: %s", resp.Status, msg)
	}

	br := bufio.NewReaderSize(resp.Body, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return skipped, err
		}
		line, tooLong, err := readLine(br)
		if tooLong {
			skipped++
		} else if len(line) > 0 {
			r := row{}
			if jerr := json.Unmarshal(line, &r); jerr != nil {
				// VictoriaLogs reports an error that happens mid-stream by
				// cutting the stream: a truncated row means a partial result.
				return skipped, fmt.Errorf("victorialogs: malformed row (response cut short?): %w", jerr)
			}
			if !fn(r) {
				return skipped, nil
			}
		}
		if errors.Is(err, io.EOF) {
			return skipped, nil
		}
		if err != nil {
			return skipped, err
		}
	}
}

// readLine reads up to the next newline. A line over maxLine is consumed to
// its end and reported as tooLong, with no content.
func readLine(br *bufio.Reader) (line []byte, tooLong bool, err error) {
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > maxLine {
				tooLong, line = true, nil
			} else {
				line = append(line, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return trimEOL(line), tooLong, err
	}
}

func trimEOL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

// stats runs a stats query and returns its rows, at most limit of them.
func (c *client) stats(ctx context.Context, logsql string, limit int) ([]row, error) {
	var rows []row
	_, err := c.query(ctx, logsql, func(r row) bool {
		rows = append(rows, r)
		return len(rows) < limit
	})
	return rows, err
}

// count runs `<logsql> | stats count() c` and returns c.
func (c *client) count(ctx context.Context, logsql string) (int, error) {
	rows, err := c.stats(ctx, logsql+" | stats count() c", 1)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	return atoi(rows[0]["c"])
}

func atoi(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("victorialogs: count %q is not an integer", s)
	}
	return n, nil
}

func (c *client) auth(req *http.Request) {
	switch {
	case c.bearer != "":
		req.Header.Set("Authorization", "Bearer "+c.bearer.Reveal())
	case c.username != "":
		req.SetBasicAuth(c.username, c.password.Reveal())
	}
}
