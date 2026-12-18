//go:build windows

package monitor

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"webshell-guard/internal/action"
	"webshell-guard/internal/config"
	"webshell-guard/internal/detector"
	"webshell-guard/internal/notify"
)

var procGetProcessHandleCount = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")

func processHandleCount(t *testing.T) uint32 {
	t.Helper()
	var n uint32
	r1, _, err := procGetProcessHandleCount.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&n)))
	if r1 == 0 {
		t.Fatalf("GetProcessHandleCount: %v", err)
	}
	return n
}

func newWatchEnv(t *testing.T) (*Engine, *config.Config, string) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "webapps")
	if err := os.MkdirAll(filepath.Join(root, "app", "static"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		WatchDirs:      []string{root},
		Extensions:     []string{".aspx", ".jsp"},
		ScanInterval:   time.Hour,
		Debounce:       100 * time.Millisecond,
		MaxFileSize:    1 << 20,
		ScoreThreshold: 6,
		Action:         "quarantine",
		QuarantineDir:  filepath.Join(dir, "quarantine"),
		LogFile:        filepath.Join(dir, "guard.log"),
		Baseline:       config.BaselineConfig{Enabled: false, File: filepath.Join(dir, "baseline.json")},
	}
	det := detector.New(6, nil, nil)
	baseline := detector.NewBaseline(cfg.Baseline.File)
	exec := action.New(cfg, notify.New(config.WebhookConfig{}, 0), baseline)
	engine, err := New(cfg, det, exec, baseline, nil)
	if err != nil {
		t.Fatal(err)
	}
	return engine, cfg, root
}

func startEngine(t *testing.T, engine *Engine) chan string {
	t.Helper()
	watchCh := make(chan string, 8)
	done := make(chan struct{})
	go func() {
		engine.Run(watchCh, make(chan error, 1))
		close(done)
	}()
	t.Cleanup(func() {
		engine.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("Close 后 Run 未退出")
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for len(engine.watcher.Roots()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("监听根目录未启动")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// 等启动时的全量扫描跑完（目录很小），避免干扰实时事件断言
	time.Sleep(200 * time.Millisecond)
	return watchCh
}

func TestRecursiveWatchDetectsNestedFile(t *testing.T) {
	engine, cfg, root := newWatchEnv(t)
	watchCh := startEngine(t, engine)

	nested := filepath.Join(root, "app", "static", "js", "deep")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(nested, "shell.aspx")
	content := `<% eval(Request.Item["z"]); var b = System.Convert.FromBase64String("eA=="); %>`
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	select {
	case p := <-watchCh:
		if !equalFoldPath(p, target) {
			t.Fatalf("告警路径不符: %s, 期望 %s", p, target)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("深层子目录新建文件未触发实时监控告警")
	}

	// watchCh 先于处置发出，轮询等待文件被隔离
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(target); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("可疑文件未被隔离")
		}
		time.Sleep(20 * time.Millisecond)
	}
	files, err := os.ReadDir(cfg.QuarantineDir)
	if err != nil || len(files) == 0 {
		t.Fatalf("隔离目录为空: %v", err)
	}
}

func TestRecursiveWatchHandleCountIndependentOfSubdirs(t *testing.T) {
	engine, _, root := newWatchEnv(t)
	_ = startEngine(t, engine)

	before := processHandleCount(t)
	for i := 0; i < 150; i++ {
		d := filepath.Join(root, "app", "static", "dir", fmt.Sprintf("sub%03d", i))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// 给事件处理留出时间（新建目录不应新增任何监听句柄）
	time.Sleep(300 * time.Millisecond)
	after := processHandleCount(t)
	if int(after)-int(before) > 20 {
		t.Fatalf("新建 150 个子目录后句柄数增长过多: %d -> %d（递归监听应为常数级）", before, after)
	}
}
