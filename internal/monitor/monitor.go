// Package monitor 实现实时监控与周期全量扫描。
package monitor

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"webshell-guard/internal/action"
	"webshell-guard/internal/aijudge"
	"webshell-guard/internal/config"
	"webshell-guard/internal/detector"
)

// dirWatcher 目录监听抽象。
// Windows 下使用单句柄递归监听（ReadDirectoryChangesW watchSubTree=true），
// 每个监控根目录只占 1 个目录句柄，避免按子目录逐个挂 watch 时占用上万个
// 目录句柄（导致目录被程序占用、无法删除，且内存暴涨）。
type dirWatcher interface {
	// AddRoot 添加一个监控根目录（递归监听其全部子目录）。
	AddRoot(root string) error
	// RemoveRoot 取消一个监控根目录。
	RemoveRoot(root string) error
	// AddSubdir 通知新建了子目录：递归监听实现下无需额外操作，逐目录实现下递归添加 watch。
	AddSubdir(dir string)
	// Roots 返回当前监控的根目录列表。
	Roots() []string
	Events() <-chan fsnotify.Event
	Errors() <-chan error
	Close() error
}

// errWatchOverflow 监听缓冲区溢出，期间可能丢失事件，需要补一次全量扫描。
var errWatchOverflow = errors.New("watch buffer overflow")

// Engine 监控引擎。
type Engine struct {
	cfg      *config.Config
	det      *detector.Detector
	exec     *action.Executor
	baseline *detector.Baseline
	ai       *aijudge.Judge // AI 复核（未启用时为 nil，方法对 nil 安全）
	watcher  dirWatcher

	mu       sync.Mutex
	pending  map[string]*time.Timer // 防抖定时器
	lastScan time.Time
	scanCh   chan<- string // 全量扫描告警推送通道（Run 启动后可用）

	scanMu sync.Mutex // 串行化全量扫描，避免启动/周期/手动扫描同时处置同一文件
}

// New 创建监控引擎。
func New(cfg *config.Config, det *detector.Detector, exec *action.Executor, baseline *detector.Baseline, ai *aijudge.Judge) (*Engine, error) {
	w, err := newDirWatcher(cfg)
	if err != nil {
		return nil, err
	}
	return &Engine{
		cfg:      cfg,
		det:      det,
		exec:     exec,
		baseline: baseline,
		ai:       ai,
		watcher:  w,
		pending:  map[string]*time.Timer{},
	}, nil
}

// Run 启动监控（阻塞），watchCh 上返回告警事件，errCh 上返回致命错误。
func (e *Engine) Run(watchCh chan<- string, _ chan<- error) {
	// 添加所有监控根目录（Windows 递归监听下每个根目录仅占 1 个句柄）
	for _, root := range e.cfg.WatchDirs {
		if err := e.watcher.AddRoot(root); err != nil {
			// 单个目录失败不阻断其他目录（容忍配置了本机不存在的目录）
			log.Printf("[monitor] 添加监控失败 %s: %v", root, err)
			continue
		}
		log.Printf("[monitor] 已开始监控: %s", root)
	}

	e.mu.Lock()
	e.scanCh = watchCh
	e.mu.Unlock()

	go e.scanLoop()

	for {
		select {
		case ev, ok := <-e.watcher.Events():
			if !ok {
				return
			}
			e.handleEvent(ev, watchCh)
		case err, ok := <-e.watcher.Errors():
			if !ok {
				return
			}
			log.Printf("[monitor] watcher 错误: %v", err)
			if errors.Is(err, errWatchOverflow) || errors.Is(err, fsnotify.ErrEventOverflow) {
				// 缓冲区溢出可能丢失事件，异步补一次全量扫描
				go e.ScanNow("overflow")
			}
		}
	}
}

// Close 释放资源。
func (e *Engine) Close() {
	_ = e.watcher.Close()
}

// ReconfigureDirs 热更新监控目录：新增目录挂监控，删掉的目录取消监控。
func (e *Engine) ReconfigureDirs(newDirs []string) {
	e.mu.Lock()
	e.cfg.WatchDirs = newDirs
	e.mu.Unlock()

	want := make(map[string]bool, len(newDirs))
	for _, d := range newDirs {
		want[normRoot(d)] = true
	}
	have := map[string]bool{}
	for _, r := range e.watcher.Roots() {
		have[normRoot(r)] = true
		if !want[normRoot(r)] {
			if err := e.watcher.RemoveRoot(r); err != nil {
				log.Printf("[monitor] 取消监控失败 %s: %v", r, err)
			} else {
				log.Printf("[monitor] 热更新: 取消监控 %s", r)
			}
		}
	}
	for _, nd := range newDirs {
		if !have[normRoot(nd)] {
			if err := e.watcher.AddRoot(nd); err != nil {
				log.Printf("[monitor] 热更新目录失败 %s: %v", nd, err)
			} else {
				log.Printf("[monitor] 热更新: 新增监控 %s", nd)
			}
		}
	}
	log.Printf("[monitor] 监控目录已更新: %v", newDirs)
}

func normRoot(p string) string {
	return strings.ToLower(filepath.Clean(p))
}

func equalFoldPath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// handleEvent 处理单个监听事件。
func (e *Engine) handleEvent(ev fsnotify.Event, watchCh chan<- string) {
	// 新目录 → 逐目录监听实现需递归加入监控；递归监听实现下已自动覆盖
	if ev.Op&fsnotify.Create == fsnotify.Create {
		if st, err := os.Stat(ev.Name); err == nil && st.IsDir() {
			if !e.cfg.IsIgnoredDir(ev.Name) {
				e.watcher.AddSubdir(ev.Name)
			}
			return
		}
	}
	if ev.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Rename) == 0 {
		return
	}
	if !e.cfg.IsWatchedExt(ev.Name) || e.cfg.IsIgnoredDir(ev.Name) {
		return
	}
	e.schedule(ev.Name, watchCh)
}

// schedule 防抖调度：debounce 时间内无新写入才真正检测。
func (e *Engine) schedule(path string, watchCh chan<- string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t, ok := e.pending[path]; ok {
		t.Reset(e.cfg.Debounce)
		return
	}
	e.pending[path] = time.AfterFunc(e.cfg.Debounce, func() {
		e.mu.Lock()
		delete(e.pending, path)
		e.mu.Unlock()
		e.checkFile(path, "realtime", watchCh)
	})
}

// checkFile 检测单个文件并按需处置。
func (e *Engine) checkFile(path, source string, watchCh chan<- string) {
	st, err := os.Stat(path)
	if err != nil {
		return // 文件可能已被删除
	}
	if st.IsDir() || st.Size() > e.cfg.MaxFileSize {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	content := string(data)

	// AI 曾判定安全且内容未变（哈希一致）：跳过检测，避免重复告警/重复请求 AI
	if e.ai.IsWhitelisted(detector.HashContent(content)) {
		return
	}

	res := e.det.Detect(content, st.Size())
	inBase, _ := e.baseline.IsBaseline(path, res.SHA256)
	malicious := !res.Clean && res.Score >= e.det.Threshold()

	// 风险字符复核：含 Process.Start / FromBase64String 等高风险 API 的文件先问 AI，
	// 判定 SAFE 直接永久加白；MALICIOUS 则按恶意处置（不足阈值也提升到阈值）。
	if e.ai.HasRisk(content) {
		if !e.ai.Enabled() {
			log.Printf("[ai] 命中风险字符但 AI 复核未启用, 沿用规则判定: %s", path)
		} else {
			verdict, aerr := e.ai.Review(context.Background(), path, content, res.SHA256)
			switch {
			case aerr != nil:
				log.Printf("[ai] 复核失败, 沿用规则判定(score=%d): %s: %v", res.Score, path, aerr)
			case verdict == aijudge.Safe:
				log.Printf("[ai] 判定安全, 已永久加白(score=%d, 命中 %d 条规则): %s",
					res.Score, len(res.Hits), path)
				return
			case verdict == aijudge.Malicious:
				log.Printf("[ai] 判定恶意(score=%d): %s", res.Score, path)
				if len(res.Hits) == 0 {
					// 无规则命中、纯 AI 判恶：补一条记录，面板上能看到依据
					res.Hits = append(res.Hits, detector.Hit{
						RuleID: "AI-JUDGE", Kind: detector.KindWebshell, Score: 0,
						Desc: "AI 判定恶意(无规则命中)",
					})
				}
				if !malicious {
					res.Clean = false
					if res.Score < e.det.Threshold() {
						res.Score = e.det.Threshold()
					}
					malicious = true
				}
			}
		}
	}

	if !malicious {
		// 干净文件：更新基线（增量学习）
		if res.Clean && e.cfg.Baseline.Enabled {
			_ = e.baseline.Update(path, res.SHA256)
		}
		return
	}

	log.Printf("[detect] 发现可疑文件(%s): %s score=%d baseline=%v",
		source, path, res.Score, inBase)
	select {
	case watchCh <- path:
	default:
	}
	if _, err := e.exec.Handle(path, res, inBase); err != nil {
		log.Printf("[detect] 处置失败 %s: %v", path, err)
	}
}

// scanLoop 周期全量兜底扫描。
func (e *Engine) scanLoop() {
	// 启动时先扫一遍
	e.ScanNow("startup")
	t := time.NewTicker(e.cfg.ScanInterval)
	defer t.Stop()
	for range t.C {
		e.ScanNow("periodic")
	}
}

// ScanNow 触发一次全量扫描（规则变更后复检已存在文件、面板手动扫描均走这里）。
// 已有扫描在进行时直接返回 false，不排队，避免密集保存规则时堆积多次全量扫描。
func (e *Engine) ScanNow(source string) bool {
	if source == "" {
		source = "manual"
	}
	if !e.scanMu.TryLock() {
		log.Printf("[scan] %s 扫描请求被跳过：已有全量扫描在进行中", source)
		return false
	}
	defer e.scanMu.Unlock()

	e.mu.Lock()
	ch := e.scanCh
	e.mu.Unlock()
	e.fullScan(source, ch)
	return true
}

// fullScan 全量扫描所有监控目录。
func (e *Engine) fullScan(source string, watchCh chan<- string) {
	start := time.Now()
	count := 0
	// 快照目录列表：手动扫描时可能刚热更新过 watch_dirs
	e.mu.Lock()
	dirs := append([]string(nil), e.cfg.WatchDirs...)
	e.mu.Unlock()
	for _, root := range dirs {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if e.cfg.IsIgnoredDir(p) && !equalFoldPath(p, root) {
					return filepath.SkipDir
				}
				return nil
			}
			if e.cfg.IsWatchedExt(p) {
				count++
				e.checkFile(p, source, watchCh)
			}
			return nil
		})
	}
	log.Printf("[scan] %s 全量扫描完成: %d 个文件, 耗时 %s", source, count, time.Since(start))
}
