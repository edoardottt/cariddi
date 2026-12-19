/*
==========
Cariddi
==========

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see http://www.gnu.org/licenses/.

	@Repository:  https://github.com/edoardottt/cariddi

	@Author:      edoardottt, https://edoardottt.com

	@License: https://github.com/edoardottt/cariddi/blob/main/LICENSE

*/

package output_test

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edoardottt/cariddi/pkg/output"
	"github.com/gocolly/colly/v2"
)

func TestStoreHTTPResponseCustomFolder(t *testing.T) {
	headers := http.Header{}
	headers.Set("Content-Type", "text/plain")

	target, err := url.Parse("http://example.com/path?q=1")
	if err != nil {
		t.Fatalf("cannot parse URL: %v", err)
	}

	response := &colly.Response{
		StatusCode: http.StatusOK,
		Body:       []byte("hello world"),
		Request: &colly.Request{
			URL:     target,
			Method:  http.MethodGet,
			Headers: &headers,
		},
		Headers: &headers,
	}

	folder := filepath.Join(t.TempDir(), "shared", "responses")

	if err := output.StoreHTTPResponse(response, folder); err != nil {
		t.Fatalf("StoreHTTPResponse returned an error: %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(folder, target.Host))
	if err != nil {
		t.Fatalf("cannot read the host folder: %v", err)
	}

	if len(entries) != 1 {
		t.Fatalf("expected 1 stored response, got %d", len(entries))
	}

	indexContent, err := os.ReadFile(filepath.Join(folder, "index.responses.txt"))
	if err != nil {
		t.Fatalf("cannot read the index file: %v", err)
	}

	index := string(indexContent)
	for _, want := range []string{target.String(), entries[0].Name(), "(200)"} {
		if !strings.Contains(index, want) {
			t.Errorf("index file does not contain %q, got: %s", want, index)
		}
	}
}
