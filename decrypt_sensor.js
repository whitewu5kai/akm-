// ========== decrypt_sensor.js ==========
// 全自动 Akamai sensor_data 解密器 — 无需 JS 文件，无需手动提供密钥
//
// 用法:
//   node decrypt_sensor.js "sensor_data_string"
//   node decrypt_sensor.js --file sensor.txt
//   node decrypt_sensor.js --test
//
// 原理: key0 从头部提取, key1 通过暴力破解 (<1秒)

// ========== 算法常量 (Akamai 全版本通用) ==========
const LCG_MULT = 65793;
const LCG_MASK1 = 4294967295;
const LCG_INC  = 4282663;
const LCG_MASK2 = 8388607;
const LCG_MOUT = 65535;
const CHAR_UB  = 127;

let TABLE = '';
const LOOKUP = new Array(127).fill(-1);
for (let i = 0; i < 127; i++) {
    if (i >= 32 && i !== 39 && i !== 34 && i !== 92) {
        LOOKUP[i] = TABLE.length;
        TABLE += String.fromCharCode(i);
    }
}
const TLEN = TABLE.length; // 92

function lcg(s) {
    s = Math.imul(s, LCG_MULT) >>> 0;
    s &= LCG_MASK1;
    s = (s + LCG_INC) >>> 0;
    s &= LCG_MASK2;
    return s;
}

// ========== Kf 逆运算 ==========
function reverseKf(enc, key) {
    let st = key, out = '';
    for (let i = 0; i < enc.length; i++) {
        const sh = (st >> 8) & LCG_MOUT;
        st = lcg(st);
        let code = enc.charCodeAt(i);
        const cp = enc.codePointAt(i);
        if (cp >= 32 && cp < CHAR_UB) code = cp;
        let idx = LOOKUP[code];
        if (idx >= 0) {
            idx = ((idx - (sh % TLEN)) % TLEN + TLEN) % TLEN;
            out += TABLE[idx];
        } else {
            out += enc.charAt(i);
        }
    }
    return out;
}

// ========== pBA(26) 逆运算 ==========
function reverseShuffle(shuffled, key) {
    const parts = shuffled.split(':');
    const len = parts.length;
    let st = key;
    const swaps = [];
    for (let i = 0; i < len; i++) {
        const a = ((st >> 8) & LCG_MOUT) % len; st = lcg(st);
        const b = ((st >> 8) & LCG_MOUT) % len; st = lcg(st);
        swaps.push([a, b]);
    }
    for (let i = swaps.length - 1; i >= 0; i--) {
        const [a, b] = swaps[i];
        const tmp = parts[a]; parts[a] = parts[b]; parts[b] = tmp;
    }
    return parts.join(':');
}

// ========== 解析头部 ==========
function parseHeader(sd) {
    const parts = [];
    let pos = 0;
    for (let i = 0; i < 7; i++) {
        const next = sd.indexOf(';', pos);
        if (next === -1) break;
        parts.push(sd.substring(pos, next));
        pos = next + 1;
    }
    return {
        version: parts[0], sendCount: parts[1], type: parts[2],
        reserved: parts[3], siteId: parseInt(parts[4]),
        hash: parts[5], counters: parts[6],
        payload: sd.substring(pos),
    };
}

// ========== 暴力破解 key1 ==========
function bruteForceKey1(afterKf, maxRange) {
    maxRange = maxRange || 20000000;
    const startT = Date.now();

    for (let k1 = 1; k1 <= maxRange; k1++) {
        // 快速预检: 只做第一次 swap 看结果开头是否可能是 {"
        // 完整 unshuffle 太慢, 先用 parts[0] 快速过滤
        const parts = afterKf.split(':');
        const len = parts.length;

        // 重放全部 swap 序列
        let st = k1;
        const swapA = new Int32Array(len);
        const swapB = new Int32Array(len);
        for (let i = 0; i < len; i++) {
            swapA[i] = ((st >> 8) & LCG_MOUT) % len; st = lcg(st);
            swapB[i] = ((st >> 8) & LCG_MOUT) % len; st = lcg(st);
        }
        // 反向 swap
        for (let i = len - 1; i >= 0; i--) {
            const a = swapA[i], b = swapB[i];
            const tmp = parts[a]; parts[a] = parts[b]; parts[b] = tmp;
        }

        const result = parts.join(':');
        if (result.charCodeAt(0) !== 123) continue; // must start with {
        if (!result.startsWith('{"ver"')) continue;
        try {
            const parsed = JSON.parse(result);
            if (parsed.ver && parsed.din) {
                return { key1: k1, result, elapsed: Date.now() - startT };
            }
        } catch(e) {}
    }
    return null;
}

// ========== 完整解密 ==========
function decrypt(sensorData) {
    const hdr = parseHeader(sensorData);
    const key0 = hdr.siteId;

    console.log(`\n${'='.repeat(60)}`);
    console.log('Akamai sensor_data 解密器 (全自动, 无需 JS/密钥)');
    console.log('='.repeat(60));
    console.log(`版本:${hdr.version} 序号:${hdr.sendCount} 类型:${hdr.type} 站点:${hdr.siteId}`);
    console.log(`哈希: ${hdr.hash}`);
    console.log(`计数: ${hdr.counters}`);
    console.log(`载荷: ${hdr.payload.length} 字符\n`);

    // Step 1: 逆 Kf (key0 = siteId)
    process.stdout.write('逆 Kf (key0=' + key0 + ')...');
    const afterKf = reverseKf(hdr.payload, key0);
    console.log(' 完成');

    // Step 2: 暴力破解 key1
    process.stdout.write('暴力破解 key1 (范围 1~20M)...');
    const found = bruteForceKey1(afterKf);

    if (!found) {
        console.log(' 失败');
        console.log('未在 20M 范围内找到 key1');
        return null;
    }

    console.log(` 命中! key1=${found.key1} (${found.elapsed}ms)\n`);

    // Step 3: 输出
    const obj = JSON.parse(found.result);
    const keys = Object.keys(obj);
    console.log(`✓ 解密成功! ${keys.length} 个字段\n`);
    console.log('-'.repeat(60));
    for (const [k, v] of Object.entries(obj)) {
        let s;
        if (typeof v === 'string') {
            s = v.length > 120 ? v.substring(0, 120) + `...[${v.length}]` : v;
        } else if (typeof v === 'object') {
            s = JSON.stringify(v);
            s = s.length > 120 ? s.substring(0, 120) + `...[${s.length}]` : s;
        } else {
            s = String(v);
        }
        console.log(`  ${k.padEnd(6)}: ${s}`);
    }
    return obj;
}

// ========== 自测 ==========
function selfTest() {
    // 用已知数据测试
    const LCG = { MULT: LCG_MULT, MASK1: LCG_MASK1, INC: LCG_INC, MASK2: LCG_MASK2 };
    function fwdKf(p, k) {
        let st=k,out='';
        for(let i=0;i<p.length;i++){const sh=(st>>8)&LCG_MOUT;st=lcg(st);let c=p.charCodeAt(i);if(p.codePointAt(i)>=32&&p.codePointAt(i)<CHAR_UB)c=p.codePointAt(i);let idx=LOOKUP[c];if(idx>=0){idx=(idx+(sh%TLEN))%TLEN;out+=TABLE[idx];}else out+=p.charAt(i);}
        return out;
    }
    function fwdShuffle(p, k) {
        const parts=p.split(':');const len=parts.length;let st=k;
        for(let i=0;i<len;i++){const a=((st>>8)&LCG_MOUT)%len;st=lcg(st);const b=((st>>8)&LCG_MOUT)%len;st=lcg(st);const tmp=parts[a];parts[a]=parts[b];parts[b]=tmp;}
        return parts.join(':');
    }
    const json = '{"ver":"testHash123=","fpt":";-1;dis;,7;true;true;true;-480;true;32;32;true;false;-1","fpc":"4540","ajr":"1,4406,2,2203","din":[{"ua":"Mozilla/5.0 Chrome/145.0.0.0"},{"npl":5},{"wow":1920},{"adp":"cpen:0,i1:0,dm:0"},{"wiw":1904},{"wih":985},{"she":1440},{"ash":1392}],"eem":"do_en,dm_en,t_en","ffs":"","og":"sm","sde":"0,0,0,0,1,0,0","pur":"https://example.com/test","mst":[{"kevl":1},{"mevl":32}]}';
    const k0 = 3293488, k1 = 854158;
    const enc = fwdKf(fwdShuffle(json, k1), k0);
    const sd = '3;0;1;0;' + k0 + ';hash;0,0,0,0,0,0;' + enc;
    const hdr = parseHeader(sd);
    const afterKf = reverseKf(hdr.payload, k0);
    const found = bruteForceKey1(afterKf, 1000000);
    const pass = found && found.key1 === k1;
    console.log(`[自测] 暴力破解: ${pass ? '✓ PASS' : '✗ FAIL'} (key1=${found?.key1}, ${found?.elapsed}ms)`);
    return pass;
}

// ========== CLI ==========
// 用法: 把 sensor_data 粘贴到同目录的 sensor.txt 中, 然后直接 node decrypt_sensor.js
// 也支持: node decrypt_sensor.js --file xxx.txt
//         node decrypt_sensor.js --test
const fs = require('fs');
const path = require('path');
const args = process.argv.slice(2);

let sd = null;

if (args[0] === '--test') {
    selfTest();
    process.exit(0);
}

if (args[0] === '--file' && args[1]) {
    sd = fs.readFileSync(args[1], 'utf-8').trim();
} else if (args.length > 0 && !args[0].startsWith('--')) {
    sd = args[0];
} else {
    // 默认读取同目录下的 sensor.txt
    const defaultFile = path.join(__dirname, 'sensor.txt');
    if (fs.existsSync(defaultFile)) {
        sd = fs.readFileSync(defaultFile, 'utf-8').trim();
        console.log('[读取] sensor.txt');
    }
}

if (!sd || !sd.startsWith('3;')) {
    console.log('用法: 把 sensor_data 粘贴到 sensor.txt, 然后运行 node decrypt_sensor.js');
    process.exit(1);
}

decrypt(sd);
