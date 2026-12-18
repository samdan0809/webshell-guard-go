//go:build windows

package monitor

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"github.com/fsnotify/fsnotify"
	"golang.org/x/sys/windows"

	"webshell-guard/internal/config"
)

// winWatchBufferSize 每个监控根目录的递归监听缓冲区大小。
// 递归监听下每个根目录只有一个句柄、一个缓冲区（与子目录数量无关），
// 因此可以给足 256KB，降低批量拷贝文件时缓冲区溢出的概率。
const winWatchBufferSize = 256 * 1024

var errWatchStopped = errors.New("watch stopped")

// winDirWatcher 基于 ReadDirectoryChangesW(watchSubTree=true) 的递归目录监听。
// 每个监控根目录只打开 1 个目录句柄（FILE_LIST_DIRECTORY），不再为每个子目录
// 单独创建句柄：既不会占用站点子目录导致无法删除，也避免上万个句柄/缓冲区。
type winDirWatcher struct {
	cfg    *config.Config
	events chan fsnotify.Event
	errors chan error
	closed chan struct{}

	closeOnce sync.Once
	mu        sync.Mutex
	closedSet bool
	watches   map[string]*winWatch // key: normRoot(root)
	wg        sync.WaitGroup
}

type winWatch struct {
	root      string
	event     windows.Handle // 重叠 I/O 完成事件
	ov        windows.Overlapped
	ready     chan struct{} // 首次 ReadDirectoryChangesW 已发出
	done      chan struct{} // 监听协程已退出
	readyOnce sync.Once

	mu      sync.Mutex
	stopped bool
	handle  windows.Handle
}

func newDirWatcher(cfg *config.Config) (dirWatcher, error) {
	return &winDirWatcher{
		cfg:     cfg,
		events:  make(chan fsnotify.Event, 8192),
		errors:  make(chan error, 16),
		closed:  make(chan struct{}),
		watches: map[string]*winWatch{},
	}, nil
}

func openDirHandle(path string) (windows.Handle, error) {
	return windows.CreateFile(
		windows.StringToUTF16Ptr(path),
		windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OVERLAPPED,
		0,
	)
}

func (w *winDirWatcher) AddRoot(root string) error {
	root = filepath.Clean(root)
	key := normRoot(root)

	w.mu.Lock()
	if w.closedSet {
		w.mu.Unlock()
		return errors.New("watcher closed")
	}
	if _, ok := w.watches[key]; ok {
		w.mu.Unlock()
		return nil
	}
	w.mu.Unlock()

	h, err := openDirHandle(root)
	if err != nil {
		return os.NewSyscallError("CreateFile", err)
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return os.NewSyscallError("CreateEvent", err)
	}
	ww := &winWatch{
		root:   root,
		handle: h,
		event:  ev,
		ready:  make(chan struct{}),
		done:   make(chan struct{}),
	}
	ww.ov.HEvent = ev

	w.mu.Lock()
	if w.closedSet {
		w.mu.Unlock()
		_ = windows.CloseHandle(ev)
		_ = windows.CloseHandle(h)
		return errors.New("watcher closed")
	}
	if _, ok := w.watches[key]; ok {
		// 并发重复添加
		w.mu.Unlock()
		_ = windows.CloseHandle(ev)
		_ = windows.CloseHandle(h)
		return nil
	}
	w.watches[key] = ww
	w.wg.Add(1)
	w.mu.Unlock()

	go w.run(ww)
	<-ww.ready // 等首次读取已挂上，避免 AddRoot 返回后到开始读取之间漏事件
	return nil
}

func (w *winDirWatcher) RemoveRoot(root string) error {
	key := normRoot(root)
	w.mu.Lock()
	ww, ok := w.watches[key]
	if ok {
		delete(w.watches, key)
	}
	w.mu.Unlock()
	if !ok {
		return nil
	}
	w.stop(ww)
	return nil
}

// AddSubdir 递归监听下新子目录自动被根目录句柄覆盖，无需额外操作。
func (w *winDirWatcher) AddSubdir(string) {}

func (w *winDirWatcher) Roots() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, 0, len(w.watches))
	for _, ww := range w.watches {
		out = append(out, ww.root)
	}
	return out
}

func (w *winDirWatcher) Events() <-chan fsnotify.Event { return w.events }
func (w *winDirWatcher) Errors() <-chan error          { return w.errors }

func (w *winDirWatcher) Close() error {
	w.closeOnce.Do(func() {
		close(w.closed)
		w.mu.Lock()
		w.closedSet = true
		watches := make([]*winWatch, 0, len(w.watches))
		for _, ww := range w.watches {
			watches = append(watches, ww)
		}
		w.watches = map[string]*winWatch{}
		w.mu.Unlock()

		for _, ww := range watches {
			w.stop(ww)
		}
		w.wg.Wait()
		close(w.events)
		close(w.errors)
	})
	return nil
}

// stop 中止某个根目录的监听并等待协程退出（退出时关闭句柄）。
func (w *winDirWatcher) stop(ww *winWatch) {
	ww.mu.Lock()
	first := !ww.stopped
	ww.stopped = true
	if first && ww.handle != windows.InvalidHandle {
		_ = windows.CancelIoEx(ww.handle, &ww.ov)
	}
	ww.mu.Unlock()
	<-ww.done
}

func (w *winDirWatcher) emitEvent(ev fsnotify.Event) {
	select {
	case w.events <- ev:
	case <-w.closed:
	}
}

func (w *winDirWatcher) emitErr(err error) {
	select {
	case w.errors <- err:
	case <-w.closed:
	}
}

func (w *winDirWatcher) isStopped(ww *winWatch) bool {
	ww.mu.Lock()
	defer ww.mu.Unlock()
	return ww.stopped
}

// reopen 在读取出错（如根目录被删除/重建）后重新打开目录句柄。
func (w *winDirWatcher) reopen(ww *winWatch) error {
	ww.mu.Lock()
	defer ww.mu.Unlock()
	if ww.stopped {
		return errWatchStopped
	}
	if ww.handle != windows.InvalidHandle {
		_ = windows.CloseHandle(ww.handle)
		ww.handle = windows.InvalidHandle
	}
	h, err := openDirHandle(ww.root)
	if err != nil {
		return err
	}
	ww.handle = h
	return nil
}

func (w *winDirWatcher) run(ww *winWatch) {
	defer w.wg.Done()
	defer func() {
		ww.mu.Lock()
		if ww.handle != windows.InvalidHandle {
			_ = windows.CloseHandle(ww.handle)
			ww.handle = windows.InvalidHandle
		}
		ww.mu.Unlock()
		_ = windows.CloseHandle(ww.event)
		close(ww.done)
	}()
	ready := func() {
		ww.readyOnce.Do(func() { close(ww.ready) })
	}
	defer ready()

	buf := make([]byte, winWatchBufferSize)
	filter := uint32(
		windows.FILE_NOTIFY_CHANGE_FILE_NAME |
			windows.FILE_NOTIFY_CHANGE_DIR_NAME |
			windows.FILE_NOTIFY_CHANGE_SIZE |
			windows.FILE_NOTIFY_CHANGE_LAST_WRITE |
			windows.FILE_NOTIFY_CHANGE_CREATION,
	)

	backoff := time.Second
	failed := false
	for {
		ww.mu.Lock()
		if ww.stopped {
			ww.mu.Unlock()
			return
		}
		ww.ov.Internal = 0
		ww.ov.InternalHigh = 0
		ww.ov.Offset = 0
		ww.ov.OffsetHigh = 0
		_ = windows.ResetEvent(ww.event)
		var retLen uint32
		err := windows.ReadDirectoryChanges(ww.handle, unsafe.SliceData(buf), uint32(len(buf)), true, filter, &retLen, &ww.ov, 0)
		ww.mu.Unlock()
		ready()

		switch {
		case err != nil && !errors.Is(err, windows.ERROR_IO_PENDING):
			// 立即失败，交给下面的错误处理
		default:
			// 异步挂起（或已完成）：统一通过 GetOverlappedResult 等待并取实际字节数。
			// 注意本机实测异步挂起时 ReadDirectoryChangesW 也可能返回非零且 retLen=0，
			// 不能以返回值判断操作是否完成。
			err = windows.GetOverlappedResult(ww.handle, &ww.ov, &retLen, true)
		}

		if err != nil {
			if w.isStopped(ww) || errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
				return
			}
			if !failed {
				w.emitErr(os.NewSyscallError("ReadDirectoryChanges", err))
				failed = true
			}
			// 根目录可能被删除或重建：尝试重新打开句柄
			if rerr := w.reopen(ww); errors.Is(rerr, errWatchStopped) {
				return
			}
			select {
			case <-w.closed:
				return
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		if failed {
			failed = false
			backoff = time.Second
		}
		if retLen == 0 {
			// 缓冲区溢出或目录被移除，期间事件可能丢失
			w.emitErr(errWatchOverflow)
			continue
		}
		w.dispatch(ww.root, buf[:retLen])
	}
}

// dispatch 解析 ReadDirectoryChangesW 返回的 FILE_NOTIFY_INFORMATION 链。
func (w *winDirWatcher) dispatch(root string, buf []byte) {
	const nameOff = int(unsafe.Offsetof(windows.FileNotifyInformation{}.FileName))
	offset := 0
	for offset+nameOff <= len(buf) {
		info := (*windows.FileNotifyInformation)(unsafe.Pointer(&buf[offset]))
		nameBytes := int(info.FileNameLength)
		if nameBytes <= 0 || offset+nameOff+nameBytes > len(buf) {
			break
		}
		name := windows.UTF16ToString(unsafe.Slice(&info.FileName, nameBytes/2))
		var op fsnotify.Op
		switch info.Action {
		case windows.FILE_ACTION_ADDED, windows.FILE_ACTION_RENAMED_NEW_NAME:
			op = fsnotify.Create
		case windows.FILE_ACTION_MODIFIED:
			op = fsnotify.Write
		case windows.FILE_ACTION_RENAMED_OLD_NAME:
			op = fsnotify.Rename
		case windows.FILE_ACTION_REMOVED:
			op = fsnotify.Remove
		}
		if op != 0 && name != "" {
			full := filepath.Join(root, name)
			if !w.cfg.IsIgnoredDir(full) {
				w.emitEvent(fsnotify.Event{Name: full, Op: op})
			}
		}
		if info.NextEntryOffset == 0 {
			break
		}
		offset += int(info.NextEntryOffset)
		if offset <= 0 || offset >= len(buf) {
			break
		}
	}
}

// 编译期确认：winDirWatcher 实现 dirWatcher 接口。
var _ dirWatcher = (*winDirWatcher)(nil)
