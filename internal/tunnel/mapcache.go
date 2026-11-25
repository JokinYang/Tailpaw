package tunnel

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/tailscale/tailcat"
)

// DERPMapFile is the relay map cache's name in the data directory.
const DERPMapFile = "derpmap.json"

// derpMapETagFile is the file next to it saying where the map came from,
// and the server's ETag for it.
const derpMapETagFile = "derpmap.etag"

// fileMapCache is tailcat.DERPMapCache on disk: the map as it was fetched,
// and beside it the URL it came from with the server's ETag. The map
// file's modification time is when it was stored.
//
// There is room for one map, and the URL is kept with it because tailcat
// asks per URL: the map of the public relay server is no answer for a
// relay of one's own. Taken for one, a device with such a relay was served
// through the public relays for as long as that map was fresh, an hour.
type fileMapCache struct{ path string }

// mapCacheRecord is what is kept beside a cached map.
type mapCacheRecord struct {
	URL  string `json:"url"`
	ETag string `json:"etag"`
}

func (c fileMapCache) recordPath() string {
	return c.path[:len(c.path)-len(".json")] + ".etag"
}

func (c fileMapCache) Get(url string) ([]byte, string, time.Time, bool) {
	var rec mapCacheRecord
	raw, err := os.ReadFile(c.recordPath())
	if err != nil || json.Unmarshal(raw, &rec) != nil || rec.URL != url {
		// Another URL's map, or a record from before the URL was kept
		// with it: neither is this URL's.
		return nil, "", time.Time{}, false
	}
	data, err := os.ReadFile(c.path)
	if err != nil {
		return nil, "", time.Time{}, false
	}
	info, err := os.Stat(c.path)
	if err != nil {
		return nil, "", time.Time{}, false
	}
	return data, rec.ETag, info.ModTime(), true
}

func (c fileMapCache) Put(url string, data []byte, etag string) error {
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	rec, err := json.Marshal(mapCacheRecord{URL: url, ETag: etag})
	if err != nil {
		return err
	}
	// The map goes first and the record after it. Stopped in between, the
	// record left over names this URL with the ETag of the map it was
	// written for, which the server answers with the map all over again,
	// or another URL, and the new map is then not taken for that one's.
	return errors.Join(writeFileAtomic(c.path, data), writeFileAtomic(c.recordPath(), rec))
}

// writeFileAtomic replaces path with data through a temporary file in the
// same directory, so that path holds either the old content or the new one.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // a no-op once the rename below succeeded
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Close()
	} else {
		tmp.Close()
	}
	if err == nil {
		err = os.Rename(tmpName, path)
	}
	return err
}

var _ tailcat.DERPMapCache = fileMapCache{}
