//go:build !windows

package monitor

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/fsnotify/fsnotify"

	"webshell-guard/internal/config"
)

// watchBufferSize 非 Windows 平台逐目录 watch 的缓冲区大小。
const watchBufferSize = 16 * 1024

// fsDirWatcher 非 Windows 平台沿用 fsnotify 逐目录监听。
type fsDirWatcher struct {
	cfg   *config.Config
	w     *fsnotify.Watcher
	mu    sync.Mutex
	roots map[string]string // normRoot -> 原始根目录
}

func newDirWatcher(cfg *config.Config) (dirWatcher, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	return &fsDirWatcher{cfg: cfg, w: w, roots: map[string]string{}}, nil
}

func (d *fsDirWatcher) AddRoot(root string) error {
	root = filepath.Clean(root)
	d.mu.Lock()
	d.roots[normRoot(root)] = root
	d.mu.Unlock()
	return d.addRecursive(root)
}

func (d *fsDirWatcher) RemoveRoot(root string) error {
	root = filepath.Clean(root)
	d.mu.Lock()
	delete(d.roots, normRoot(root))
	d.mu.Unlock()
	for _, p := range d.w.WatchList() {
		if pathUnder(p, root) {
			_ = d.w.Remove(p)
		}
	}
	return nil
}

func (d *fsDirWatcher) AddSubdir(dir string) {
	_ = d.addRecursive(dir)
}

func (d *fsDirWatcher) Roots() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.roots))
	for _, r := range d.roots {
		out = append(out, r)
	}
	return out
}

func (d *fsDirWatcher) Events() <-chan fsnotify.Event { return d.w.Events }
func (d *fsDirWatcher) Errors() <-chan error          { return d.w.Errors }
func (d *fsDirWatcher) Close() error                  { return d.w.Close() }

// addRecursive 递归添加目录到 watcher。
func (d *fsDirWatcher) addRecursive(root string) error {
	return filepath.WalkDir(root, func(p string, de os.DirEntry, err error) error {
		if err != nil {
			return nil // 单个条目失败不中断
		}
		if de.IsDir() {
			if d.cfg.IsIgnoredDir(p) && !equalFoldPath(p, root) {
				log.Printf("[monitor] 忽略目录: %s", p)
				return filepath.SkipDir
			}
			if err := d.w.AddWith(p, fsnotify.WithBufferSize(watchBufferSize)); err != nil {
				log.Printf("[monitor] 添加监控失败 %s: %v", p, err)
			}
		}
		return nil
	})
}

// pathUnder 判断 p 是否等于 root 或位于 root 之下。
func pathUnder(p, root string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

var _ dirWatcher = (*fsDirWatcher)(nil)
