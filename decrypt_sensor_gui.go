// Akamai sensor_data 反解 GUI — 纯 Win32 API, 零依赖
//
// 编译: go build -ldflags "-s -w -H windowsgui" -o decrypt_sensor_gui.exe decrypt_sensor_gui.go

package main

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// ==================== 算法常量 ====================

const (
	lcgMult  uint32 = 65793
	lcgInc   uint32 = 4282663
	lcgMask2 uint32 = 0x7FFFFF
	lcgMout  uint32 = 0xFFFF
	charUB   byte   = 127
	tLen            = 92
)

var (
	charTable  [tLen]byte
	charLookup [128]int8
)

func init() {
	for i := range charLookup {
		charLookup[i] = -1
	}
	idx := 0
	for i := 0; i < 127; i++ {
		if i >= 32 && i != 34 && i != 39 && i != 92 {
			charLookup[i] = int8(idx)
			charTable[idx] = byte(i)
			idx++
		}
	}
}

func lcg(s uint32) uint32 {
	s *= lcgMult
	return (s + lcgInc) & lcgMask2
}

func reverseKf(enc string, key int) string {
	st := uint32(key)
	out := make([]byte, len(enc))
	for i := 0; i < len(enc); i++ {
		sh := int((st >> 8) & lcgMout)
		st = lcg(st)
		c := enc[i]
		if c >= 32 && c < charUB {
			idx := int(charLookup[c])
			if idx >= 0 {
				idx = ((idx - (sh % tLen)) % tLen + tLen) % tLen
				out[i] = charTable[idx]
			} else {
				out[i] = c
			}
		} else {
			out[i] = c
		}
	}
	return string(out)
}

type sensorHeader struct {
	version, sendCount, typ, reserved string
	siteId                            int
	hash, counters, payload           string
}

func parseHeader(sd string) sensorHeader {
	var h sensorHeader
	fields := make([]string, 0, 7)
	pos := 0
	for i := 0; i < 7; i++ {
		idx := strings.IndexByte(sd[pos:], ';')
		if idx == -1 {
			break
		}
		fields = append(fields, sd[pos:pos+idx])
		pos += idx + 1
	}
	if len(fields) >= 7 {
		h.version = fields[0]
		h.sendCount = fields[1]
		h.typ = fields[2]
		h.reserved = fields[3]
		fmt.Sscanf(fields[4], "%d", &h.siteId)
		h.hash = fields[5]
		h.counters = fields[6]
	}
	h.payload = sd[pos:]
	return h
}

type bruteResult struct {
	key1    int
	json    string
	elapsed time.Duration
}

func bruteForce(afterKf string, maxRange int) *bruteResult {
	parts := strings.Split(afterKf, ":")
	n := len(parts)
	nw := runtime.NumCPU()
	target := `{"ver"`

	start := time.Now()
	var found int64 = -1
	var wg sync.WaitGroup
	var mu sync.Mutex
	var result *bruteResult
	chunk := (maxRange + nw - 1) / nw

	for w := 0; w < nw; w++ {
		lo := w*chunk + 1
		hi := lo + chunk
		if hi > maxRange+1 {
			hi = maxRange + 1
		}
		wg.Add(1)
		go func(lo, hi int) {
			defer wg.Done()
			idx := make([]int, n)
			sA := make([]int, n)
			sB := make([]int, n)
			for k1 := lo; k1 < hi; k1++ {
				if k1&0xFFFF == 0 && atomic.LoadInt64(&found) >= 0 {
					return
				}
				for i := range idx {
					idx[i] = i
				}
				st := uint32(k1)
				for i := 0; i < n; i++ {
					sA[i] = int((st >> 8) & lcgMout) % n
					st = lcg(st)
					sB[i] = int((st >> 8) & lcgMout) % n
					st = lcg(st)
				}
				for i := n - 1; i >= 0; i-- {
					idx[sA[i]], idx[sB[i]] = idx[sB[i]], idx[sA[i]]
				}
				if parts[idx[0]] != target {
					continue
				}
				var sb strings.Builder
				sb.Grow(len(afterKf))
				sb.WriteString(parts[idx[0]])
				for i := 1; i < n; i++ {
					sb.WriteByte(':')
					sb.WriteString(parts[idx[i]])
				}
				js := sb.String()
				var obj map[string]interface{}
				if err := json.Unmarshal([]byte(js), &obj); err != nil {
					continue
				}
				if _, ok := obj["ver"]; !ok {
					continue
				}
				mu.Lock()
				if atomic.CompareAndSwapInt64(&found, -1, int64(k1)) {
					result = &bruteResult{k1, js, time.Since(start)}
				}
				mu.Unlock()
				return
			}
		}(lo, hi)
	}
	wg.Wait()
	return result
}

func prettyJSON(s string) string {
	var out strings.Builder
	indent := 0
	inStr := false
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			out.WriteByte(c)
			esc = false
			continue
		}
		if inStr {
			out.WriteByte(c)
			if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
			out.WriteByte(c)
		case '{', '[':
			out.WriteByte(c)
			indent++
			out.WriteByte('\n')
			for j := 0; j < indent; j++ {
				out.WriteString("  ")
			}
		case '}', ']':
			out.WriteByte('\n')
			indent--
			for j := 0; j < indent; j++ {
				out.WriteString("  ")
			}
			out.WriteByte(c)
		case ',':
			out.WriteByte(c)
			out.WriteByte('\n')
			for j := 0; j < indent; j++ {
				out.WriteString("  ")
			}
		case ':':
			out.WriteString(": ")
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}

func decryptToString(sensorData string) string {
	hdr := parseHeader(sensorData)
	key0 := hdr.siteId
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("版本: %s  序号: %s  类型: %s  站点: %d\r\n", hdr.version, hdr.sendCount, hdr.typ, hdr.siteId))
	sb.WriteString(fmt.Sprintf("哈希: %s\r\n", hdr.hash))
	sb.WriteString(fmt.Sprintf("载荷: %d 字符  CPU: %d 核\r\n", len(hdr.payload), runtime.NumCPU()))
	sb.WriteString("─────────────────────────────\r\n")

	afterKf := reverseKf(hdr.payload, key0)
	r := bruteForce(afterKf, 20_000_000)
	if r == nil {
		sb.WriteString("\r\n未在 20M 范围内找到 key1")
		return sb.String()
	}

	sb.WriteString(fmt.Sprintf("key0 = %d    key1 = %d    耗时: %v\r\n", key0, r.key1, r.elapsed))
	sb.WriteString("─────────────────────────────\r\n\r\n")

	pretty := prettyJSON(r.json)
	pretty = strings.ReplaceAll(pretty, "\n", "\r\n")
	sb.WriteString(pretty)
	return sb.String()
}

// ==================== Win32 GUI ====================

const (
	_WS_OVERLAPPED  = 0x00000000
	_WS_CAPTION     = 0x00C00000
	_WS_SYSMENU     = 0x00080000
	_WS_MINIMIZEBOX = 0x00020000
	_WS_VISIBLE     = 0x10000000
	_WS_CHILD       = 0x40000000
	_WS_VSCROLL     = 0x00200000
	_WS_TABSTOP     = 0x00010000
	_WS_EX_CLIENT   = 0x00000200

	_ES_MULTI   = 0x0004
	_ES_AUTOVS  = 0x0040
	_ES_RONLY   = 0x0800
	_BS_DEFPUSH = 0x0001

	_WM_CREATE  = 0x0001
	_WM_DESTROY = 0x0002
	_WM_CLOSE   = 0x0010
	_WM_SETTEXT = 0x000C
	_WM_GETTEXT = 0x000D
	_WM_GETTXTL = 0x000E
	_WM_SETFONT = 0x0030
	_WM_COMMAND = 0x0111
	_EM_LIMIT   = 0x00C5

	_SW_SHOW      = 5
	_IDC_ARROW    = 32512
	_COLOR_WINDOW = 5
	_CS_HREDRAW   = 2
	_CS_VREDRAW   = 1
	_BN_CLICKED   = 0
	_FW_NORMAL    = 400
	_CLEARTYPE_Q  = 5

	_IDC_INPUT  = 1001
	_IDC_OUTPUT = 1002
	_IDC_DECODE = 1003
	_IDC_CLEAR  = 1004
)

type wndClassEx struct {
	size      uint32
	style     uint32
	wndProc   uintptr
	clsExtra  int32
	wndExtra  int32
	instance  uintptr
	icon      uintptr
	cursor    uintptr
	bg        uintptr
	menuName  *uint16
	className *uint16
	iconSm    uintptr
}

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      [2]int32
}

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")

	pRegClass      = user32.NewProc("RegisterClassExW")
	pCreateWin     = user32.NewProc("CreateWindowExW")
	pDefWndProc    = user32.NewProc("DefWindowProcW")
	pShowWin       = user32.NewProc("ShowWindow")
	pUpdateWin     = user32.NewProc("UpdateWindow")
	pGetMsg        = user32.NewProc("GetMessageW")
	pTranslateMsg  = user32.NewProc("TranslateMessage")
	pDispatchMsg   = user32.NewProc("DispatchMessageW")
	pPostQuit      = user32.NewProc("PostQuitMessage")
	pSendMsg       = user32.NewProc("SendMessageW")
	pGetModHandle  = kernel32.NewProc("GetModuleHandleW")
	pLoadCursor    = user32.NewProc("LoadCursorW")
	pCreateFont    = gdi32.NewProc("CreateFontW")
	pDestroyWin    = user32.NewProc("DestroyWindow")
	pSetFocus      = user32.NewProc("SetFocus")
	pDeleteObj     = gdi32.NewProc("DeleteObject")
	pEnableWin     = user32.NewProc("EnableWindow")
	pIsDialogMsg   = user32.NewProc("IsDialogMessageW")
)

var (
	hwndMain   uintptr
	hwndInput  uintptr
	hwndOutput uintptr
	hwndDecode uintptr
	hwndClear  uintptr
	hFont      uintptr
)

func u16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func getText(h uintptr) string {
	n, _, _ := pSendMsg.Call(h, _WM_GETTXTL, 0, 0)
	if n == 0 {
		return ""
	}
	buf := make([]uint16, n+1)
	pSendMsg.Call(h, _WM_GETTEXT, n+1, uintptr(unsafe.Pointer(&buf[0])))
	return syscall.UTF16ToString(buf)
}

func setText(h uintptr, s string) {
	p := u16(s)
	pSendMsg.Call(h, _WM_SETTEXT, 0, uintptr(unsafe.Pointer(p)))
}

func setFont(h uintptr) { pSendMsg.Call(h, _WM_SETFONT, hFont, 1) }

func wndProcCb(hwnd, m, wp, lp uintptr) uintptr {
	switch m {
	case _WM_CREATE:
		hwndMain = hwnd
		createUI(hwnd)
		return 0
	case _WM_COMMAND:
		if (wp>>16)&0xFFFF == _BN_CLICKED {
			switch wp & 0xFFFF {
			case _IDC_DECODE:
				onDecode()
			case _IDC_CLEAR:
				onClear()
			}
		}
		return 0
	case _WM_CLOSE:
		pDestroyWin.Call(hwnd)
		return 0
	case _WM_DESTROY:
		if hFont != 0 {
			pDeleteObj.Call(hFont)
		}
		pPostQuit.Call(0)
		return 0
	}
	r, _, _ := pDefWndProc.Call(hwnd, m, wp, lp)
	return r
}

func createUI(hwnd uintptr) {
	inst, _, _ := pGetModHandle.Call(0)

	var negH int32 = -15
	hFont, _, _ = pCreateFont.Call(
		uintptr(*(*uint32)(unsafe.Pointer(&negH))), 0, 0, 0, _FW_NORMAL, 0, 0, 0,
		1, 0, 0, _CLEARTYPE_Q, 0,
		uintptr(unsafe.Pointer(u16("Consolas"))))

	mkStatic := func(text string, x, y, w, h int) {
		s, _, _ := pCreateWin.Call(0,
			uintptr(unsafe.Pointer(u16("STATIC"))),
			uintptr(unsafe.Pointer(u16(text))),
			_WS_CHILD|_WS_VISIBLE,
			uintptr(x), uintptr(y), uintptr(w), uintptr(h),
			hwnd, 0, inst, 0)
		setFont(s)
	}

	mkEdit := func(id, x, y, w, h int, ro bool) uintptr {
		style := uintptr(_WS_CHILD | _WS_VISIBLE | _WS_VSCROLL | _WS_TABSTOP | _ES_MULTI | _ES_AUTOVS)
		if ro {
			style |= _ES_RONLY
		}
		e, _, _ := pCreateWin.Call(_WS_EX_CLIENT,
			uintptr(unsafe.Pointer(u16("EDIT"))), 0, style,
			uintptr(x), uintptr(y), uintptr(w), uintptr(h),
			hwnd, uintptr(id), inst, 0)
		setFont(e)
		pSendMsg.Call(e, _EM_LIMIT, 10*1024*1024, 0)
		return e
	}

	mkBtn := func(text string, id, x, y, w, h int, def bool) uintptr {
		style := uintptr(_WS_CHILD | _WS_VISIBLE | _WS_TABSTOP)
		if def {
			style |= _BS_DEFPUSH
		}
		b, _, _ := pCreateWin.Call(0,
			uintptr(unsafe.Pointer(u16("BUTTON"))),
			uintptr(unsafe.Pointer(u16(text))),
			style,
			uintptr(x), uintptr(y), uintptr(w), uintptr(h),
			hwnd, uintptr(id), inst, 0)
		setFont(b)
		return b
	}

	W := 776

	mkStatic("sensor_data:", 12, 8, W, 20)
	hwndInput = mkEdit(_IDC_INPUT, 12, 30, W, 150, false)

	hwndDecode = mkBtn("反  解", _IDC_DECODE, 12, 190, 100, 34, true)
	hwndClear = mkBtn("清  空", _IDC_CLEAR, 122, 190, 100, 34, false)

	mkStatic("结果:", 12, 234, W, 20)
	hwndOutput = mkEdit(_IDC_OUTPUT, 12, 256, W, 330, true)

	pSetFocus.Call(hwndInput)
}

func cleanInput(raw string) string {
	raw = strings.ReplaceAll(raw, "\r", "")
	raw = strings.ReplaceAll(raw, "\n", "")
	raw = strings.TrimSpace(raw)

	// 带外层引号: 浏览器直接复制的 JSON 字符串 "3;0;1;0;..."
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		var s string
		if json.Unmarshal([]byte(raw), &s) == nil {
			return strings.TrimSpace(s)
		}
	}

	// 没有外层引号但内部有 \" : 用户手动去掉了引号
	if strings.Contains(raw, `\"`) {
		wrapped := `"` + raw + `"`
		var s string
		if json.Unmarshal([]byte(wrapped), &s) == nil {
			return strings.TrimSpace(s)
		}
		// fallback: 简单替换
		raw = strings.ReplaceAll(raw, `\"`, `"`)
		raw = strings.ReplaceAll(raw, `\\`, `\`)
	}

	return raw
}

func onDecode() {
	input := cleanInput(getText(hwndInput))

	if input == "" {
		setText(hwndOutput, "请输入 sensor_data")
		return
	}
	if !strings.HasPrefix(input, "3;") {
		setText(hwndOutput, "格式错误: sensor_data 应以 3; 开头\r\n\r\n提示: 直接从浏览器复制即可，带引号也没关系")
		return
	}

	pEnableWin.Call(hwndDecode, 0)
	pEnableWin.Call(hwndClear, 0)
	setText(hwndOutput, "解密中...")

	go func() {
		result := decryptToString(input)
		setText(hwndOutput, result)
		pEnableWin.Call(hwndDecode, 1)
		pEnableWin.Call(hwndClear, 1)
	}()
}

func onClear() {
	setText(hwndInput, "")
	setText(hwndOutput, "")
	pSetFocus.Call(hwndInput)
}

func main() {
	runtime.LockOSThread()

	inst, _, _ := pGetModHandle.Call(0)
	cursor, _, _ := pLoadCursor.Call(0, _IDC_ARROW)

	cls := u16("AkmDecrypt")
	wc := wndClassEx{
		size:      uint32(unsafe.Sizeof(wndClassEx{})),
		style:     _CS_HREDRAW | _CS_VREDRAW,
		wndProc:   syscall.NewCallback(wndProcCb),
		instance:  inst,
		cursor:    cursor,
		bg:        _COLOR_WINDOW + 1,
		className: cls,
	}
	pRegClass.Call(uintptr(unsafe.Pointer(&wc)))

	style := uintptr(_WS_OVERLAPPED | _WS_CAPTION | _WS_SYSMENU | _WS_MINIMIZEBOX | _WS_VISIBLE)
	pCreateWin.Call(0,
		uintptr(unsafe.Pointer(cls)),
		uintptr(unsafe.Pointer(u16("Akamai Sensor 反解"))),
		style,
		0x80000000, 0x80000000, 810, 640,
		0, 0, inst, 0)

	pShowWin.Call(hwndMain, _SW_SHOW)
	pUpdateWin.Call(hwndMain)

	var m msg
	for {
		ret, _, _ := pGetMsg.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if ret == 0 || int32(ret) == -1 {
			break
		}
		isDlg, _, _ := pIsDialogMsg.Call(hwndMain, uintptr(unsafe.Pointer(&m)))
		if isDlg == 0 {
			pTranslateMsg.Call(uintptr(unsafe.Pointer(&m)))
			pDispatchMsg.Call(uintptr(unsafe.Pointer(&m)))
		}
	}
}
