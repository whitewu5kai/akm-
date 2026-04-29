// ========== decrypt_sensor.go ==========
// Akamai sensor_data 全自动解密器 — Go 多线程暴力碰撞
//
// 编译: go build -o decrypt_sensor.exe decrypt_sensor.go
// 用法:
//   decrypt_sensor "sensor_data_string"
//   decrypt_sensor --file sensor.txt
//   decrypt_sensor --test
//
// 原理: key0 从头部提取, key1 通过多核并行暴力碰撞 (<1秒)

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ========== 算法常量 (Akamai 全版本通用) ==========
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

// ========== Kf 逆运算 ==========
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

// ========== Kf 正向 (自测用) ==========
func forwardKf(plain string, key int) string {
	st := uint32(key)
	out := make([]byte, len(plain))
	for i := 0; i < len(plain); i++ {
		sh := int((st >> 8) & lcgMout)
		st = lcg(st)
		c := plain[i]
		if c >= 32 && c < charUB {
			idx := int(charLookup[c])
			if idx >= 0 {
				idx = (idx + (sh % tLen)) % tLen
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

// ========== Shuffle 正向 (自测用) ==========
func forwardShuffle(plain string, key int) string {
	parts := strings.Split(plain, ":")
	n := len(parts)
	st := uint32(key)
	for i := 0; i < n; i++ {
		a := int((st>>8)&lcgMout) % n
		st = lcg(st)
		b := int((st>>8)&lcgMout) % n
		st = lcg(st)
		parts[a], parts[b] = parts[b], parts[a]
	}
	return strings.Join(parts, ":")
}

// ========== 解析头部 ==========
type sensorHeader struct {
	version   string
	sendCount string
	typ       string
	reserved  string
	siteId    int
	hash      string
	counters  string
	payload   string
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
		h.siteId, _ = strconv.Atoi(fields[4])
		h.hash = fields[5]
		h.counters = fields[6]
	}
	h.payload = sd[pos:]
	return h
}

// ========== 暴力破解结果 ==========
type bruteResult struct {
	key1    int
	json    string
	elapsed time.Duration
}

// ========== 多线程暴力碰撞 key1 ==========
func bruteForceKey1(afterKf string, maxRange int) *bruteResult {
	parts := strings.Split(afterKf, ":")
	n := len(parts)
	numWorkers := runtime.NumCPU()
	target := `{"ver"`

	hasTarget := false
	for _, p := range parts {
		if p == target {
			hasTarget = true
			break
		}
	}
	if !hasTarget {
		fmt.Println(`  [警告] 分段中未找到 {"ver", 数据可能有误`)
	}

	start := time.Now()
	var found int64 = -1
	var progress int64

	var wg sync.WaitGroup
	var mu sync.Mutex
	var result *bruteResult

	chunkSize := (maxRange + numWorkers - 1) / numWorkers

	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				p := atomic.LoadInt64(&progress)
				elapsed := time.Since(start).Seconds()
				if elapsed > 0 {
					pct := float64(p) / float64(maxRange) * 100
					speed := float64(p) / elapsed / 1e6
					fmt.Printf("\r  进度: %5.1f%%  %.1fM key/s  ", pct, speed)
				}
			case <-done:
				return
			}
		}
	}()

	for w := 0; w < numWorkers; w++ {
		lo := w*chunkSize + 1
		hi := lo + chunkSize
		if hi > maxRange+1 {
			hi = maxRange + 1
		}

		wg.Add(1)
		go func(lo, hi int) {
			defer wg.Done()

			indices := make([]int, n)
			swapA := make([]int, n)
			swapB := make([]int, n)

			for k1 := lo; k1 < hi; k1++ {
				if k1&0xFFFF == 0 {
					atomic.AddInt64(&progress, 65536)
					if atomic.LoadInt64(&found) >= 0 {
						return
					}
				}

				for i := range indices {
					indices[i] = i
				}

				st := uint32(k1)
				for i := 0; i < n; i++ {
					swapA[i] = int((st >> 8) & lcgMout) % n
					st = lcg(st)
					swapB[i] = int((st >> 8) & lcgMout) % n
					st = lcg(st)
				}

				for i := n - 1; i >= 0; i-- {
					a, b := swapA[i], swapB[i]
					indices[a], indices[b] = indices[b], indices[a]
				}

				if parts[indices[0]] != target {
					continue
				}

				var sb strings.Builder
				sb.Grow(len(afterKf))
				sb.WriteString(parts[indices[0]])
				for i := 1; i < n; i++ {
					sb.WriteByte(':')
					sb.WriteString(parts[indices[i]])
				}
				jsonStr := sb.String()

				var obj map[string]interface{}
				if err := json.Unmarshal([]byte(jsonStr), &obj); err != nil {
					continue
				}
				if _, ok := obj["ver"]; !ok {
					continue
				}

				mu.Lock()
				if atomic.CompareAndSwapInt64(&found, -1, int64(k1)) {
					result = &bruteResult{
						key1:    k1,
						json:    jsonStr,
						elapsed: time.Since(start),
					}
				}
				mu.Unlock()
				return
			}
		}(lo, hi)
	}

	wg.Wait()
	close(done)
	fmt.Print("\r" + strings.Repeat(" ", 50) + "\r")
	return result
}

// ========== 按 JSON 原始 key 顺序输出 ==========
func printOrderedJSON(jsonStr string) {
	dec := json.NewDecoder(strings.NewReader(jsonStr))
	dec.Token() // {
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			break
		}
		key := keyTok.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			break
		}
		s := string(raw)
		if len(s) > 120 {
			s = s[:120] + fmt.Sprintf("...[%d]", len(s))
		}
		fmt.Printf("  %-8s: %s\n", key, s)
	}
}

// ========== 完整解密 ==========
func decrypt(sensorData string) {
	hdr := parseHeader(sensorData)
	key0 := hdr.siteId

	sep := strings.Repeat("=", 60)
	fmt.Println()
	fmt.Println(sep)
	fmt.Println("Akamai sensor_data 解密器 (Go 多线程)")
	fmt.Println(sep)
	fmt.Printf("版本: %s  序号: %s  类型: %s  站点: %d\n", hdr.version, hdr.sendCount, hdr.typ, hdr.siteId)
	fmt.Printf("哈希: %s\n", hdr.hash)
	fmt.Printf("计数: %s\n", hdr.counters)
	fmt.Printf("载荷: %d 字符\n", len(hdr.payload))
	fmt.Printf("CPU:  %d 核\n\n", runtime.NumCPU())

	// Step 1: 逆 Kf
	fmt.Printf("[1/2] 逆 Kf (key0=%d)...", key0)
	t0 := time.Now()
	afterKf := reverseKf(hdr.payload, key0)
	fmt.Printf(" 完成 (%v)\n", time.Since(t0))

	// Step 2: 暴力碰撞 key1
	maxRange := 20_000_000
	fmt.Printf("[2/2] 暴力碰撞 key1 (范围 1~%dM, %d 线程)\n", maxRange/1_000_000, runtime.NumCPU())

	result := bruteForceKey1(afterKf, maxRange)

	if result == nil {
		fmt.Printf("  未在 %dM 范围内找到 key1\n", maxRange/1_000_000)
		return
	}

	fmt.Printf("  命中! key1=%d (%v)\n\n", result.key1, result.elapsed)

	// Step 3: 输出
	var obj map[string]interface{}
	json.Unmarshal([]byte(result.json), &obj)
	fmt.Printf("解密成功! %d 个字段\n\n", len(obj))
	fmt.Println(strings.Repeat("-", 60))
	printOrderedJSON(result.json)

	// 写入文件
	outFile := "sensor_decoded.json"
	os.WriteFile(outFile, []byte(result.json), 0644)
	fmt.Printf("\n原始 JSON 已写入 %s\n", outFile)

	// 也写一份格式化的
	outPretty := "sensor_decoded_pretty.json"
	pretty, _ := json.MarshalIndent(obj, "", "  ")
	os.WriteFile(outPretty, pretty, 0644)
	fmt.Printf("格式化 JSON 已写入 %s\n", outPretty)
}

// ========== 自测 ==========
func selfTest() {
	testJSON := `{"ver":"testHash123=","fpt":";-1;dis;,7;true;true;true;-480;true;32;32;true;false;-1","fpc":"4540","ajr":"1,4406,2,2203","din":[{"ua":"Mozilla/5.0 Chrome/145.0.0.0"},{"npl":5},{"wow":1920},{"adp":"cpen:0,i1:0,dm:0"},{"wiw":1904},{"wih":985},{"she":1440},{"ash":1392}],"eem":"do_en,dm_en,t_en","ffs":"","og":"sm","sde":"0,0,0,0,1,0,0","pur":"https://example.com/test","mst":[{"kevl":1},{"mevl":32}]}`
	k0, k1 := 3293488, 854158

	// 正向加密
	enc := forwardKf(forwardShuffle(testJSON, k1), k0)
	sd := fmt.Sprintf("3;0;1;0;%d;hash;0,0,0,0,0,0;%s", k0, enc)

	// 逆向解密
	hdr := parseHeader(sd)

	// 验证 reverseKf 正确性
	afterKf := reverseKf(hdr.payload, k0)
	afterKfExpect := forwardShuffle(testJSON, k1)
	if afterKf != afterKfExpect {
		fmt.Println("[自测] reverseKf: FAIL")
		fmt.Printf("  期望长度: %d, 实际长度: %d\n", len(afterKfExpect), len(afterKf))
		for i := 0; i < len(afterKf) && i < len(afterKfExpect); i++ {
			if afterKf[i] != afterKfExpect[i] {
				fmt.Printf("  首个差异位置: %d (期望 %d, 实际 %d)\n", i, afterKfExpect[i], afterKf[i])
				break
			}
		}
		return
	}
	fmt.Println("[自测] reverseKf: PASS")

	// 暴力碰撞
	fmt.Printf("[自测] 暴力碰撞 key1 (范围 1M, %d 线程)...\n", runtime.NumCPU())
	result := bruteForceKey1(afterKf, 1_000_000)

	if result != nil && result.key1 == k1 {
		fmt.Printf("[自测] 暴力碰撞: PASS (key1=%d, %v)\n", result.key1, result.elapsed)
	} else {
		got := -1
		if result != nil {
			got = result.key1
		}
		fmt.Printf("[自测] 暴力碰撞: FAIL (期望 key1=%d, 实际=%d)\n", k1, got)
	}
}

// ========== 入口 ==========
func main() {
	runtime.GOMAXPROCS(runtime.NumCPU())
	args := os.Args[1:]

	if len(args) > 0 && args[0] == "--test" {
		selfTest()
		return
	}

	var sd string

	if len(args) >= 2 && args[0] == "--file" {
		data, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Printf("读取失败: %v\n", err)
			os.Exit(1)
		}
		sd = strings.TrimSpace(string(data))
	} else if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
		sd = args[0]
	} else {
		// 默认读取 sensor.txt
		for _, dir := range []string{".", filepath.Dir(os.Args[0])} {
			f := filepath.Join(dir, "sensor.txt")
			if data, err := os.ReadFile(f); err == nil {
				sd = strings.TrimSpace(string(data))
				fmt.Printf("[读取] %s\n", f)
				break
			}
		}
	}

	if sd == "" || !strings.HasPrefix(sd, "3;") {
		fmt.Println("Akamai sensor_data 解密器 (Go 多线程)")
		fmt.Println()
		fmt.Println("用法:")
		fmt.Println("  decrypt_sensor \"sensor_data_string\"")
		fmt.Println("  decrypt_sensor --file sensor.txt")
		fmt.Println("  decrypt_sensor --test")
		fmt.Println()
		fmt.Println("也可把 sensor_data 粘贴到 sensor.txt 后直接运行")
		os.Exit(1)
	}

	decrypt(sd)
}
