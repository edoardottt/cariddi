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

package utils_test

import (
	"os"
	"path/filepath"
	"testing"

	fileUtils "github.com/edoardottt/cariddi/internal/file"
)

func TestCreateIndexOutputFile(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "shared", "responses")

	fileUtils.CreateIndexOutputFile(folder, "index.responses.txt")

	if _, err := os.Stat(filepath.Join(folder, "index.responses.txt")); err != nil {
		t.Fatalf("index file was not created: %v", err)
	}
}
