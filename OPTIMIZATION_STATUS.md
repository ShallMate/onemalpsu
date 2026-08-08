# OneMalPSU 当前实现、OT/编码与优化现状

更新时间：2026-08-08
工作目录：`/home/lgw/yacl/examples/onemalpsu`
论文：`paper.md`
仓库父提交：`3c2fec8915f44b331ecc7fbca06b92e7f0865be1`
本文描述：该提交之上的本轮实现与实测结果

## 0. 2026-08-08 checked APRR24 最小增量的当前状态

### 0.1 先给不会误解的结论

本轮没有删除、替换或绕过半诚实分支。`sh_psu` 仍然使用原 raw
APRR24 SSOPRF、semi-honest GMW 和原半诚实 EQOTE；本节新增的文件只被
`checked_aprr24` smoke target 和未来的
`SsoprfBackend::kAprr24OneSidedChecked` 使用。

正式 `SecurityProfile::kMaliciousSender` 目前仍然 fail closed。原因不是
active GMW 没有实现，也不再是缺少一个可运行的 `F2/F3` consistency
primitive。本轮已经实现并实测了恶意 P1 方向的 Stationary OT-dBit、F64
arithmetic FCom、40 个 sacrifice 和 `B=5` bucket consistency。尚未完成的是把
该 primitive 接入 SecureJoin APRR24 evaluator 的两个 hook，并把第二个 hook
与现有 physical F4 choice state 绑定。

当前代码没有把 raw APRR24、普通 Silent OT 或一个本地 hash check 冒充成
完整 checked SSOPRF，也没有取消 `NormalizeOptions` 中的 fail-closed。

### 0.2 本轮实际增加的最小 primitive

新增：

```text
checked_aprr24/stationary_dbit.h
checked_aprr24/stationary_dbit.cc
```

它使用一次持久的 malicious Stationary Silent COT，并按 ABHNS OT-dBit
orientation rule 从同一 COT seeds 导出二进制和三进制加法份额。默认
compression code 仍由 `silent_code.h` 选择，即默认 Tungsten，也可显式切换
ECC7/ExAcc7。

对每个保留坐标，输出满足：

```text
P1.bit XOR P2.bit = P1.trit + P2.trit mod 3, result in {0,1}
P1.bit_tag = P2.bit_key XOR P1.bit * Delta
```

候选坐标以概率 `2/3` 保留。实现没有使用固定 `2x` 候选池，而是使用：

```text
ceil(1.5 * count) + 12 * sqrt(count) + 128
```

因此目标规模上候选浪费接近理论下限 `1.5x`。discard bitmap 只依赖 sender
两条随机 seed 的 F3 hash 是否相等，与 receiver choice 无关。

本机同进程 LocalAsyncSocket 的实测为：

| primitive | 输出数 | 时间 |
| --- | ---: | ---: |
| malicious Stationary OT-dBit | 32,768 | 0.0184 s |
| malicious Stationary OT-dBit | 1,048,576 | 0.2688 s |

smoke 同时检查 F2 reconstruction、F3 reconstruction 和全局 COT MAC
relation。其输出现在由下一节的 arithmetic FCom consistency compiler 继续
认证，不再停留在未认证的 F3 share。

### 0.3 新增的 F64/AVX-512 packed F2/F3 consistency

新增：

```text
checked_aprr24/f64t.h/.cc
checked_aprr24/f64t_context.h
checked_aprr24/f3_fcom.h/.cc
checked_aprr24/f2_f3_consistency.h/.cc
```

校验域改为：

```text
GF(3^64) = GF(3)[X] / (X^64 + X^3 + 2)
```

这里遵循论文的统计安全参数 `lambda=40`，没有把它错误地当成 128-bit
统计安全。域大小为：

```text
64 * log2(3) = 101.44 bits
```

即使对 polynomial residual checks 取保守的 `2^31` 总次数联合界，
失败概率仍不超过约 `2^-70.4`，高于论文要求的 40 bit。

具体实现包含：

1. `SilentVole<F64t,F3>` 直接生成 base-field random FCom；
2. 任意 F3 输入的 correction 使用 radix-3 packing，每 5 个 trit 只发送 1
   byte，即平均 0.2 byte/trit；
3. Silent VOLE extension 后保留一个独立 VOLE 作 one-time-padded random
   polynomial sacrifice，挑战在相关性固定后由 P2 发送；
4. field element 使用两个 `uint64_t` bit-plane；
5. fixed-field multiplication 的 8 个独立实例使用 AVX-512 批处理，且没有
   secret-indexed table；
6. polynomial MAC compression 按指数模 8 分流，再用 AVX-512 同时执行 8
   条 Horner chain；
7. F64 标量乘法、fixed multiplication、AVX-512 batch multiplication和
   13-byte canonical encoding 均与独立 schoolbook polynomial reference
   做随机差分检查。

完整 consistency 使用 `B=5,C=40`：

```text
m = 5 * output_count + 40
```

P2 在 F2/F3 commitments 固定后才发送随机 permutation。40 个 candidate
同时打开 F2/F3 shares 与各自 MAC。每个剩余 bucket 打开四个 F2 difference，
并检查对应的 F3 affine residual：

```text
c = b_j XOR b_0
c=0: r = t_j - t_0
c=1: r = t_j + t_0 - 1
```

F2 difference 不发送逐坐标 128-bit tag。实现从挑战 seed 为每个 opening
生成一个 128-bit binary coefficient column，形成 128 条随机线性 MAC 方程，
每个 chunk 只发送 128 个 aggregate block，即 2 KiB。F3 的全部 bucket
residual 使用一次 GF(3^64) polynomial MAC check，每个 chunk 的最终 opening
只有 26 bytes。

同机、单进程 `LocalAsyncSocket`、`-O3 -march=native`、单 consistency session
的结果为：

| 实现 | 输出 dBits | candidates | 时间 |
| --- | ---: | ---: | ---: |
| 旧 F82、逐元素直接 B=5 reference | 32,768 | 163,880 | 1.9826 s |
| 新 F64/AVX-512 packed consistency | 32,768 | 163,880 | 0.3404 s |
| 新 F64/AVX-512 packed consistency | 32,768 | 163,880 | 0.3273 s |
| 新 F64/AVX-512 packed consistency | 32,768 | 163,880 | 0.3335 s |

三次中位数为 0.3335 秒，相对旧 reference 为约 5.94 倍加速。进一步在同一
session 和同一 Delta 下连续执行 32 个 `2^15` chunk，等价输出 `2^20`
dBits；包含随后其他 smoke 的完整进程 wall time 为 9.96 秒，峰值 RSS 为
71,832 KiB。第一个 chunk 为 0.334 秒，后续 chunk 主要稳定在
0.292--0.304 秒。

这一结果只说明 consistency primitive 已经达到可流式使用的实现状态。它还
没有改变 raw/semi-honest APRR24，也没有解除 formal malicious profile 的
fail-closed；正式接线仍需要把输出映射到 APRR24 的 random-input 和 committed
choice 两个 state。

### 0.4 已验证但没有接入正式路径的 reference modulus conversion

下面这些文件构成正确性 reference：

```text
checked_aprr24/f3.h
checked_aprr24/packed_f3_matrix.h/.cc
checked_aprr24/subfield_vole.h/.cc
checked_aprr24/checked_mod3_ot.h/.cc
```

reference 路径实现了：

1. P1 获得 authenticated random `rho in F3`；
2. `eta=u1-rho` 的 authenticated opening；
3. 真实 physical 1-out-of-3 random OT；
4. sender table rotation；
5. `v1 XOR v2 = mu(u1+u2)` 的逐坐标关系。

它使用 malicious Stationary Silent COT 产生 selected seed，并为每个坐标发送
一个 17-byte F82t correction，把 COT correlation 映射到统一 arithmetic MAC
domain。该做法关系正确，但通信和时间都不是 `n=2^20` 可接受的实现。

实测 APRR24 一个 `2^15` item batch 的 modulus conversion 有：

```text
rows       = 256
items      = 32,768
coordinates = 8,388,608
time       = 24.4082 s
max RSS    = 143,284 KiB
```

完整 `n=2^20` 有 32 个这样的 batch，仅这一阶段的线性外推已经约 781 秒；
17 byte/coordinate correction 更会产生数 GiB 通信。因此它只保留为代数关系和
篡改检查的 reference，不能作为论文性能实现，也没有解除正式 profile 的
fail-closed。

### 0.5 旧逐元素 reference 与当前实现的差别

旧 reference 对每个 prime-field trit 都使用完整 F82 FCom，32,768 个输出需要
1.9826 秒、峰值 RSS 115,644 KiB。当前版本没有改变 `B=5,C=40` 的代数和
cut-and-choose 安全语义；它替换的是 field、correction encoding、F2 opening
verification 和 polynomial compression hot path。因此 5.94 倍加速不是通过
减少 sacrifice、bucket size 或统计参数得到的。

当前 candidate/output 比仍为 5。`7 -> 4` code consistency 可以把该比率降为
1.75，但需要完整的 authenticated multiplication/Quicksilver bitness 与 XOR
polynomial check；当前代码没有省略这些步骤后假装实现 code consistency。

### 0.6 F82t、F64t 和“84/64”的准确说明

旧 PackedFCom 和 checked modulus-conversion reference 仍使用 `F3^82`，不是
84 bit。`82` 来自：

```text
82 * log2(3) = 129.97 bits
```

这样最大的 `512 * 2^20` residual 做一次随机多项式压缩后，域大小扣除
`log2(L)` 仍约有 107 bit soundness。它明显高于论文的 40-bit statistical
target，也接近 128-bit authentication target。

新的 F2/F3 consistency 正式使用 `F3^64`：

```text
64 * log2(3) = 101.44 bits
```

此前只替换 field、仍走逐坐标 extension-field reference 时，F64t 为
18.0263 秒，F82t 为 24.4082 秒，只减少约 26%。当前实现同时加入 base-field
F3 VOLE、5-trit correction packing 和 AVX-512 eight-way compression，所以在
完整 B=5 consistency 上得到约 5.94 倍，而不是把以前的 26% field-only 结果
误写成最终结果。

PEQT 比较宽度与这里无关。当前 `n=2^20, lambda=40` 的 PEQT width 是 62，
不是 82、84，也不是旧公式得到的 80：

```text
w_eq = lambda + ceil(log2(n)) + 2 = 62
```

### 0.7 正式最小增量还必须完成什么

不改变 APRR24 主体的最小正式接线仍然只有两个 hook：

```text
aprr24_stages.h::input_correlation
aprr24_stages.h::modulus_conversion
```

当前 packed cross-characteristic consistency session 已经存在。两个 hook
仍需完成的具体接线是：

1. input hook：authenticated omega、`h=G(omega)`、role-OT selected-message
   audit、delta correction，并把 arithmetic authentication state 传到 A map；
2. modulus hook：复用 SecureJoin 已有 F4BitOt correlation，绑定 physical
   choice 与 authenticated F3 rho，处理 choice 3/range，并验证 eta opening；
3. 两个 audit 都必须在 OKVS 发送前结束；
4. session 必须按 `2^15` item chunk 流式处理，不能保存完整 `n=2^20`
   中间 tags；
5. raw APRR24 函数和半诚实调用保持原样，只有 checked backend 构造这些
   sessions。

也就是说，后续工作应直接把当前 consistency session 接到 random-input hook，
并暴露/复用 SecureJoin F4BitOt 的未压缩 choice-authentication state接入第二个
hook；不能再走“每 trit 一个 F82t correction/VOLE”的路线。若后续要把
candidate/output 比从 5 进一步降到 1.75，才需要完整实现 `7 -> 4`
code-based consistency 及其 authenticated multiplication checks。

## 1. 结论先写清楚

当前代码同时保留了半诚实和恶意发送方两套执行分支，没有用恶意分支覆盖或删除半诚实分支。

| 命令 | equality | 最终传输 | 当前实际状态 |
| --- | --- | --- | --- |
| `sh_psu` | 原普通 GMW，semi-honest Silent triple | SoftSpoken value-only EQOTE | 完整保留的半诚实分支 |
| `psu` | 新 one-sided authenticated GMW，root 只向 P2 认证打开 | malicious Stationary Silent tuple OTE，或 KOS | active PEQT 已实现；checked APRR24 尚未接入，因此整体仍标为 prototype |
| `psu_eqote` | 新 one-sided authenticated GMW，输出 canonical XOR shares | malicious Stationary Silent tuple EQOTE，或 KOS | active SSPEQT 已实现；checked APRR24 尚未接入，因此整体仍标为 prototype |

现在已经实现的恶意组件是：

- 恶意 P1 输入先固定的 authenticated input procedure；
- GF(2^128) one-sided wire MAC；
- malicious Stationary Silent COT 生成的 authenticated input/output masks；
- 每个 AND 使用两个 committed-choice cross-term OT，choice correction 在发送方 correction 前认证打开；
- COT block 先经过带 session/batch/gate/lane/branch tweak 的 full-block TMMO，再取一位作为 ROT pad；
- 每个 AND 输出用第三个 COT mask 重新认证，避免依赖不成立的“投影后 triple”关系；
- 每个 equality layer 的先提交、后挑战、聚合 MAC 检查；
- PEQT root 的 authenticated opening；
- SSPEQT root 的 authenticated re-randomization 和 canonical XOR output shares；
- malicious Stationary Silent tuple OTE/EQOTE。

目前唯一仍阻止完整 `malicious-sender` profile 启用的核心密码学缺口是 checked APRR24 SSOPRF：

- authenticated random-input correlation `(omega,a,b)`；
- role-reversed OT message audit；
- `delta=x XOR omega` correction；
- authenticated random trit choice `rho`；
- `eta=u1-rho` authenticated opening；
- 当前物理 1-out-of-4 路径的 choice-3 range/dummy 处理。

因此代码仍然把 `psu`/`psu_eqote` 输出标签写成 `malicious-sender-prototype`。这不是因为 GMW 仍是普通 GMW，而是因为 SSOPRF 仍是 raw APRR24。真正的 `kMaliciousSender` 会 fail closed，不会偷偷回退到 raw SSOPRF。

## 2. 用户问的“OT 到底是什么”

当前代码不是全程只使用一种 OT。不同阶段实际使用如下。

| 阶段 | 半诚实分支 | `psu` / `psu_eqote` 当前分支 | 备注 |
| --- | --- | --- | --- |
| 外层 OPRF | volePSI `RsOprf`，`mMalicious=true` | 同左 | 只存在于 `psu`/`psu_eqote`；`sh_psu` 不需要外层 OPRF |
| raw APRR24 SSOPRF key OT | SecureJoin 内部 Silent OT | 同左 | 目前仍是 raw evaluator |
| APRR24 modulus conversion | SecureJoin F4BitOt，物理 1-out-of-4 | 同左 | `mUseMod2F4Ot=true`，不是物理 1-out-of-3 |
| 半诚实 GMW triples | libOTe Silent OT，Stationary，`SilentSecType::SemiHonest` | 不使用 | `sh_psu` 专用 |
| active GMW masks/AND | 不使用 | libOTe malicious Silent COT，Stationary | 每条 persistent lane 固定一个全局 GF(2^128) `Delta`；每 AND 为 2 个 committed-choice OT + 1 个 output commitment；COT 经 full-block TMMO 转 ROT |
| Silent OTE/EQOTE | 不使用 | malicious Stationary Silent random OT | 每 item 一个 ROT key，扩展成三 lane tuple pad |
| KOS OTE/EQOTE | 不使用 | YACL KOS OT extension | 一次扩展完整请求；当前仍为 3 logical OT/item |
| 半诚实 value-only EQOTE | YACL SoftSpoken OT，构造参数 `(2,0,false,false)` | 不使用 | 一次 setup，随后跨 batch 连续取 pad；1 OT/item |

### 2.1 Stationary、Tungsten 和 ECC7 的关系

这三个词不是同一层参数：

- `Stationary` 是 Silent OT 的噪声分布/状态复用模式，即 `SdNoiseDistribution::Stationary`；
- `Tungsten` 是 Silent OT 的 compression code，即 `MultType::Tungsten`；
- 这里所谓 `ECC7` 对应 libOTe 枚举 `MultType::ExAcc7`，环境变量同时接受 `ecc7` 和 `exacc7`。

当前 example 自己持有的 Silent OT 默认配置为：

```text
security:    按调用者选择 SemiHonest 或 Malicious
distribution: Stationary
compression:  Tungsten
```

切换命令：

```bash
# 默认，也是当前 2^20 推荐值
ONEMALPSU_SILENT_CODE=tungsten ./run_onemalpsu.sh sh_psu 20 20 1

# ECC7 / ExAcc7
ONEMALPSU_SILENT_CODE=ecc7 ./run_onemalpsu.sh sh_psu 20 20 1

# 兼容别名
ONEMALPSU_SILENT_CODE=exacc7 ./run_onemalpsu.sh sh_psu 20 20 1
```

另外还保留 `exconv7x24` 和 `default`/`blkacc3x32` 作为显式实验选项。进程启动行会打印实际选择，例如：

```text
silent_code=tungsten
```

需要区分：`silent_code.h` 控制本 example 自己创建的 GMW/OTE Silent 实例。SecureJoin APRR24 依赖内部的 F4 correlation generator 自己配置 compression code；当前依赖源码的 F4 batch 同样显式设置了 `Tungsten`，但它不通过 `ONEMALPSU_SILENT_CODE` 切换。

### 2.2 为什么默认选 Tungsten，不选 ECC7

在带 triple sacrifice 的同一版 active GMW 上做过 `2^16` 同机比较：

| compression code | receiver time | total comm | max RSS |
| --- | ---: | ---: | ---: |
| Tungsten | 7.653 s | 32.526 MB | 1,079,748 KB |
| ExAcc7 / ECC7 | 24.243 s | 34.188 MB | 2,758,064 KB |

因此当前机器和 `2^20` 目标规模上默认使用 Tungsten。ECC7 没有删除，可通过环境变量直接切换。

## 3. 用户问的“编码是什么”

### 3.1 集合元素和外层 tag

- 集合元素类型：`uint128_t`，固定 128 bit；
- 网络和本地 `oc::block` 转换：16 字节原样 `memcpy`，不做文本/十六进制编码；
- 当前 x86 主机上的 PEQT bit extraction 按该 128-bit 内存值的低位到高位处理；
- 外层 OPRF tag：一个 128-bit block。

### 3.2 APRR24 SSOPRF

- key：完整 `AltModPrf::KeyType`，4 个 128-bit block，共 512 bit；
- query：一个 128-bit block；
- strong input expansion：SecureJoin APRR24 的公开 `G` map；
- key multiplication 中间值：512 个 F3 坐标；
- `A` map 后：256 个 F3 坐标；
- modulus conversion：逻辑 ternary value，当前物理使用 F4BitOt 的 2-bit choice，即 `{0,1,2,3}`；
- `B` map 输出：128-bit XOR share；
- 两方 share 关系：诚实 raw 路径中 `s1 XOR s2 = F(k,x)`。

当前 raw SSOPRF 的输出向量按 sender 随机排列后的 coordinate index 原序保存，不做额外 hash table 对齐。

### 3.3 PEQT 输入投影和 circuit

完整 SSOPRF value 仍是 128 bit，但 equality 只比较低 `w_eq` bit：

```text
w_eq = min(128, statistical_security + ceil(log2(n)) + 2)
```

在 `n=2^20`、`statistical_security=40` 时：

```text
w_eq = 62
n * 2^-w_eq <= 2^-42
```

半诚实 GMW 的输入编码：

1. 每个 `uint128_t` 复制低 `ceil(w_eq/8)` 字节；
2. 最后一个字节清掉超过 `w_eq` 的高位；
3. circuit 内部转成 bit-sliced SIMD wire；
4. 两方输入先 XOR，随后做平衡 AND reduction tree；
5. 每个 item 消耗 `w_eq-1` 个 AND triple。

active GMW 不先构造 byte matrix，而是直接按：

```text
wire_index = bit * item_count + item
```

把低 `w_eq` bit 排成 bit-major `BitVector`。输入 wire 初始表示的是 XNOR bit，所以平衡 AND tree 的 root 正好是 equality bit。

### 3.4 active GMW 的 authentication 编码

P1 是可能恶意的一方，P2 持有全局：

```text
Delta in GF(2^128)
```

每个 P1 Boolean share `c` 对应：

```text
P1 tag A
P2 key B
A = B XOR c * Delta
```

聚合检查使用 P2 在收到整层 P1 opening shares 后新采样的 128-bit challenge。challenge 经 PRG 扩展成每个 wire 的 GF(2^128) 系数，P1 只返回一个聚合 tag，P2 验证：

```text
sum chi_i A_i
  = sum chi_i B_i
    XOR Delta * sum_{c_i=1} chi_i
```

所以 tag 不是“每 bit 发送一个 128-bit MAC”。128-bit tags 保存在本地预处理状态中，网络只发送 packed opening bits、一个 challenge 和一个 aggregate tag。

### 3.5 OKVS 编码

默认 CLI 使用 BandOKVS：

- key：128 bit；
- payload：128-bit SSOPRF value；
- `band_length=180`；
- `num_vars=ceil(1.03*n)`，整数实现为 `(103*n+99)/100`；
- receiver 每 session 采样新的 public 128-bit seed；
- 网络 payload 第一个 block 是 public seed，后面是 OKVS encoding blocks。

Baxos 后端仍保留。其默认 `bin_size` 已从 `n/4` 改为：

```text
target = n / (8 * thread_budget)
bin_size = clamp(round_up_power_of_two(target), 2^12, 2^15)
```

并且保证不超过 `n`。可用 `ONEMALPSU_BAXOS_BIN_SIZE` 显式覆盖。当前 CLI 默认仍选择 BandOKVS，因此本轮几次 `2^20` 协议运行没有实际走 Baxos；`2^12..2^15` 的 Baxos encode/decode microbenchmark 尚未完成，不能把这些 BandOKVS 数字误写成 Baxos 调参结果。

### 3.6 tuple OTE/EQOTE 编码

恶意协议形态的最终 tuple 是三个 128-bit lane：

```text
(value, outer_oprf_tag, ssoprf_sender_share)
```

Silent 后端每 item 只生成一个 ROT key pair `(K0,K1)`。一个 key 用 fixed-key TMMO 按以下 tweak 扩展：

```text
(global_item_index, fixed_domain XOR lane)
```

得到 lane 0/1/2 三个独立 128-bit pad。发送方只发送 active branch 的三个 ciphertext blocks，不再发送另一个全零 branch。

EQOTE 中若 sender share 为 `a`、receiver share 为 `b`，只有：

```text
a = b  <=>  equality bit a XOR b = 0
```

时 receiver 拿到相同 key 并恢复有效 tuple。错误 key 解出的 tuple 由完整 outer OPRF tag 和完整 128-bit SSOPRF share 静默拒绝。

半诚实 `sh_psu` 的 value-only EQOTE 只传 value，但另外传一个 128-bit validity marker：

```text
cipher[0] = value XOR pad(key,index,lane=0)
cipher[1] = fixed_marker XOR pad(key,index,lane=1)
```

因此合法集合元素 `0` 不再被当成“无效 sentinel”。

## 4. 三个协议入口的当前实际调用链

### 4.1 `sh_psu`

```text
sender input random permutation
  -> raw APRR24 SSOPRF
  -> receiver builds OKVS(y -> F_sso(k,y))
  -> sender Decode(P,x_i) XOR s1_i
  -> semi-honest XOR-shared GMW equality
  -> SoftSpoken value-only EQOTE + validity marker
  -> receiver sort/unique union
```

安全和实现边界：

- 使用普通 GMW，不带 wire MAC；
- triple Silent OT 明确设置 `SilentSecType::SemiHonest`；
- 这是保留的半诚实快速路径；
- 没有被 active GMW 的额外成本污染。

### 4.2 `psu`

```text
sender input random permutation
  -> malicious RsOPRF outer tags
  -> raw APRR24 SSOPRF
  -> receiver OKVS
  -> one-sided active PEQT, root authenticated-open only to P2
  -> classic tuple OTE selected by clear equality bit
  -> outer tag + SSOPRF share checks
  -> receiver sort/unique union
```

P1 不再通过旧的：

```cpp
SendPackedBits(ctx, membership_share, ...)
```

把未认证 root share 交给 P2。active backend 内部已经完成 root opening 和 MAC verification，P2 不返回 acceptance bit。

### 4.3 `psu_eqote`

```text
sender input random permutation
  -> malicious RsOPRF outer tags
  -> raw APRR24 SSOPRF
  -> receiver OKVS
  -> one-sided active SSPEQT
  -> canonical XOR equality shares
  -> tuple EQOTE
  -> outer tag + SSOPRF share checks
  -> receiver sort/unique union
```

SSPEQT root 不公开。它先和一个 fresh jointly-shared authenticated random wire 做 XOR，只打开差值：

```text
d = root XOR random_wire
```

该 opening 对 P1 share 做聚合 MAC 验证。随后输出：

```text
P1 canonical share = random_wire_1
P2 canonical share = random_wire_2 XOR d
```

两者 XOR 仍等于 root，但任一方单独看不到 equality。这个重随机化也确保最后一层 AND 输出经过认证检查，不会因为 SSPEQT root 不打开而漏掉最后一层。

## 5. one-sided authenticated GMW 的具体实现

实现文件：

```text
GMW/OneSidedActiveGmw.h
GMW/OneSidedActiveGmw.cpp
```

旧文件 `GMW/Gmw.*` 和 `GMW/SilentTripleGen.*` 继续作为半诚实后端，没有删除。

### 5.1 恶意输入固定

预处理给 P1 一个 authenticated random bit `r`。在线 P1 先发送：

```text
d = q1 XOR r
```

P2 将自己的 XNOR input share 设为：

```text
q2 XOR d XOR 1
```

两方 XOR 为：

```text
r XOR q2 XOR d XOR 1
  = NOT(q1 XOR q2)
```

P1 的完整 `d` 向量在任何依赖 P2 comparison input 的 AND opening 前发送，因此定义并固定了 P1 的实际比较输入。

### 5.2 committed-choice AND 的生成

当前 active GMW 不再声称从 GF(2^128) block 的任意 bit projection 可以直接得到 authenticated Beaver triple。每个 AND 使用三个 malicious Stationary Silent COT correlation：

```text
rho_x:       第一项 cross-term OT 的随机 physical choice
rho_y:       第二项 cross-term OT 的随机 physical choice
output_mask: 对计算出的 P1 output share 重新认证
```

所有 correlation 共享 P2 持有的全局 `Delta`，并满足 `A=B XOR c*Delta`。在 `n=2^20,w=62` 时 equality tree 有 `61*n` 个 AND，因此是约 1.92 亿个 COT，另加 input/output masks。

### 5.3 在线 AND layer

对输入 XOR shares `x=x1 XOR x2`、`y=y1 XOR y2`，一层中的每个 AND 按以下顺序执行：

1. P1 先发送并认证打开 `eta_x=x1 XOR rho_x`、`eta_y=y1 XOR rho_y`；
2. P2 收到整层 opening 后才发送 fresh challenge，P1 返回一个 aggregate MAC；
3. 对 COT `A=B XOR rho*Delta`，双方使用完整 128-bit block 做 TMMO；tweak 唯一绑定 session、batch、global gate、cross lane 和 branch；
4. P2 对每个 cross term 只发送一个 correlated-message correction bit `d=p0 XOR p1 XOR peer_share`；P1 使用 `p_rho XOR rho*d`，P2 使用 `p0 XOR eta*peer_share`，两者 XOR 正好是目标 cross term；
5. 双方分别加上本地项 `x1*y1` 和 `x2*y2`，得到正确 AND 的 XOR shares；
6. P1 用第三个 COT mask 发送 packed correction，将自己的 output share 重新认证；下一层 choice opening或最终 root opening会检查它。

每层只有聚合 opening/MAC frame、聚合 cross correction frame 和 output re-authentication frame，没有逐 gate 网络消息。这里不能把 COT block 的某一固定线性 bit 直接当 OT pad：同一 `Delta` 跨 gate 复用时会泄漏 receiver-wire XOR。当前实现先做 correlation-robust TMMO，因此不再存在该线性投影漏洞。TMMO 以 8 个 AES block 为一组在 L1/register 工作集内计算，避免物化整层 hash 输入/输出。

### 5.4 persistent Stationary lane 和内存布局

active PEQT 现在不是每个 `2^13` batch 新建一次完整会话：

- 每条并发 lane 只建立一个 coproto socket；
- 每条 lane 只采样一个全局 `Delta` 和 session id；
- `SilentOtExtReceiver/Sender` 对象在该 lane 的所有 batch 间持续存在，SoftSpoken base-OT extender state 被复用；
- 每个 batch 仍生成 fresh expanded COT output，batch id 进入 TMMO domain separation；
- 单核时不再为每个 batch 创建 `std::async`；多核时是固定 persistent lanes 按 round-robin 处理 batch；
- equality wire 使用 `AuthView` 和两层 ping-pong storage，删除逐 wire、逐 layer 的完整 `Slice`；
- choice-difference MAC 直接聚合 `wire.auth XOR rho.auth`，不再构造中间 auth vector；
- P1 的 MAC kernel 只读 tags，P2 才读取 keys 和 selected bits；系数按 1024 blocks 批量生成，并使用 4 个独立 GF(2^128) accumulator。

Stationary 在这里表示 base-extension state 可持续复用，不表示 expanded COT 可以重用；后者每个 batch 都是 fresh 的。

### 5.5 两种输出模式

- `kOpenToP2`：P1 root share 先发送，P2 后发挑战并验 MAC；只 P2 重构 clear equality；
- `kXorShared`：root 和 fresh joint random wire 的差值被认证打开，双方保留 canonical XOR shares。

## 6. 为什么原来的半诚实分支会慢

旧的 17--28 秒不是 equality online tree 本身慢，主要是 Silent preprocessing 的配置问题：

1. `party_threads=1` 以前没有约束 PEQT parallel batch，默认会取 `hardware_concurrency()`，旧数字不是严格单核；
2. 每个 PEQT batch 都新建 socket、GMW、SilentTripleGen 和 base correlation setup；
3. 旧 triple generator 把一次大请求拆成多个独立 Silent instances；
4. compression code 使用旧默认 `BlkAcc3x32` 时，本机 `2^20` 真单线程路径约 27.6 秒；
5. equality width 原来是 80 bit，不是现在的 62 bit；
6. production circuit 还构造大量 `addPrint` node/string。

改成 Stationary + Tungsten，并保留真实单线程预算后，当前 `sh_psu 2^20` receiver 是 8.351 秒。也就是说，半诚实分支没有因为 active GMW 变慢；它走独立的普通 GMW 后端。其余约 8 秒主要都在 Step 2 的 raw APRR24、OKVS 和普通 GMW preprocessing/online，而不是最终 EQOTE。

## 7. 这次实际修改了什么

### 7.1 安全模式和分支隔离

新增：

```text
SecurityProfile::{kSemiHonest,kMaliciousSenderPrototype,kMaliciousSender}
SsoprfBackend::{kAprr24Raw,kAprr24OneSidedChecked}
PeqtBackend::{kSemiHonestGmw,kOneSidedAuthenticatedGmw}
```

实际组合：

```text
sh_psu:
  kSemiHonest + raw APRR24 + semi-honest GMW

psu / psu_eqote:
  kMaliciousSenderPrototype + raw APRR24 + one-sided authenticated GMW

kMaliciousSender:
  必须 checked APRR24 + one-sided authenticated GMW
  checked APRR24 未完成前 fail closed
```

### 7.2 随机性和 key

- 删除 SSOPRF/PEQT 生产路径的固定 `ZeroBlock`/`OneBlock` seed；
- 使用 `FastRandU128()` 初始化各本地 PRNG；
- SSOPRF key 直接采样完整 512 bit；
- sender 三个协议入口都只做一次 fresh Fisher-Yates permutation；
- OKVS seed 每 session 新采样并随 payload 发送。

### 7.3 PEQT 和 GMW

- PEQT width 在 `2^20` 从 80 降到 62；
- 删除 production equality circuit 的 `addPrint`；
- 修复 thread budget，使 `parallel_batches * gmw_threads <= party_threads`；
- 半诚实 triple generator 改为单 Stationary instance；
- 新增独立 active GMW backend；
- active backend 默认内部 batch 由 `2^14` 调为 `2^13`，半诚实 backend 仍为 `2^17`；
- active backend 增加 persistent lane、同一 lane 的 global `Delta`、8-way TMMO、AuthView/ping-pong wire storage 和融合 MAC aggregation；
- `SilentOtExtSender/Receiver::configure()` 现在仅在所需 COT 数变化时调用。此前虽然对象跨 batch 保留，但每批重新 `configure()` 会把 Stationary PPRF 的 expanded 状态重置，实际上没有复用；现在相同尺寸的连续 batch 真正复用 base-correlation/PPRF 状态，每批 expanded COT 仍由内部 counter 保证 fresh；
- active COT 的 share 改为一个 flat arena，input mask、两个 cross-choice 和 output mask 都是 view；authentication block 直接 view 到 libOTe 持有的 `mA/mB`，删除多份百万 block 拷贝；
- `n` 为 128 的倍数时，active 输入按 128 item 调用 `transpose128` 直接生成 bit-sliced wires；任意尾 batch 仍保留标量正确性路径。

### 7.4 OTE/EQOTE

- Silent tuple OTE/EQOTE 从 3 OT/item、6 ciphertext blocks/item 改成 1 ROT/item、3 ciphertext blocks/item；
- Silent 配置为 malicious + Stationary + selectable Tungsten/ECC7；
- KOS 对完整请求只调用一次 extension，消除跨 batch pad reuse；
- 半诚实 SoftSpoken value-only EQOTE 增加 validity marker，合法元素 0 正确保留。

### 7.5 OKVS 和 union

- BandOKVS `1.03n` 改为向上取整；
- public seed 改为 session-specific，并且现在真实进入 band layout 的 AES hash；原实现只用该 seed 初始化 free variables，band matrix 仍固定为 `AES(ZeroBlock)`，所以失败重试并不会换矩阵；
- 修复 band elimination 的 zero-row 死循环：XOR 消元得到 `raw_band==0` 时不再继续右移零值；若 RHS 非零则返回失败并使用新 public layout seed 重试，最多 32 次；
- BandOKVS 的 band 临时数组改为 RAII owner，消除 `malloc` 后未释放；
- Baxos 按 `n/(8*thread_budget)` 选择 cache-sized、2 的幂 bin，默认约束在 `2^12..2^15`，并提供显式环境变量覆盖；
- union 从弱 `high64 XOR low64` unordered hash 改为 sort/unique；
- 测试检查改为排序 + binary search，避免恶意输入 hash flooding。

### 7.7 OKVS payload 生命周期

- receiver 直接在一个 `yacl::Buffer` 中编码 `[public_seed | OKVS blocks]`，随后用 move 发送，不再先构造 encoding vector 再复制到 payload；
- sender 直接从接收 buffer 的第 1 个 block 后解码，不再复制出临时 `p` vector；
- receiver 的本地 PRF values/payload 和 sender 的接收 buffer 都在进入 PEQT 前离开作用域；
- 这项修改减少了临时拷贝和 live range，但 `2^20` 的峰值 RSS 仍由 active Stationary COT/PPRF workspace 决定，因此不能把它误写成已解决全部内存瓶颈。

### 7.6 checked APRR24 基础件的本轮修复

- `F82t::FromTrits` 和 `F82t::Decode` 改为从全零对象开始构造，清除未初始化高位和非法 `11` coefficient 的来源；
- generic Silent VOLE 的 receiver/sender 输出在调用前按 `count+1` 预分配；原实现把空 vector 传入 libOTe，checked 路径实际会得到空相关性；
- 每批额外生成并牺牲最后一个 VOLE。它作为 uniform mask 遮住公开的随机线性组合，避免 correlation check 泄露以后会被 correction 到真实 committed data 的线性方程；
- persistent VOLE session 记录已配置 capacity，后续相同或更小请求复用 Stationary/SoftSpoken 基础状态，同时每批仍消费 fresh expanded correlation；
- 所有 coproto 接收缓冲区按精确 wire length 预分配，不再以空 vector 接收固定长度 frame；
- 所有跨 `co_await` 的编码发送缓冲区改为命名 owner 后 move，避免临时 vector 在异步发送完成前析构；
- 新增 `checked_f82t_vole_smoke`，连续运行 `1024` 和 `257` 两批以覆盖 capacity reuse，并验证 VOLE relation、固定 `Delta`、FCom commit、compressed zero check 与 authenticated opening。

## 8. `2^20` 实测结果

### 8.1 环境和口径

| 项目 | 值 |
| --- | --- |
| CPU | Intel Core i7-1165G7，4 cores / 8 threads，12 MiB L3 |
| RAM | 15 GiB |
| transport | 同机两个进程，loopback |
| `|X|` | 1,048,576 |
| `|Y|` | 1,048,576 |
| intersection | 700 |
| expected union | 2,096,452 |
| OKVS | BandOKVS |
| stat sec | 40 |
| party thread budget | 每方 1 |
| Silent distribution | Stationary |
| compression | Tungsten |

`total_comm_mb` 是代码统计的一方完整 transcript 总量，两方打印相同数字，不应再乘二。`/usr/bin/time -v` 的 Maximum resident set size 是 wrapper 进程树的最大 RSS 口径。

### 8.2 半诚实 `sh_psu`

命令：

```bash
/usr/bin/time -v ./run_onemalpsu.sh --ote-backend=silent sh_psu 20 20 1
```

结果：

| 指标 | 值 |
| --- | ---: |
| sender protocol time | 8.173 s |
| receiver protocol time | 8.351 s |
| total communication | 345.438 MB |
| raw SSOPRF communication | 256.048 MB |
| OKVS/link communication | 16.481 MB |
| semi-honest PEQT communication | 32.886 MB |
| Step 2 receiver time | 8.061 s |
| value-only EQOTE time | 0.129 s |
| value-only EQOTE communication | 40.024 MB |
| maximum RSS | 576,960 KB |
| union | 2,096,452，正确 |

同一真实单线程口径下，旧 compression/default 路径 receiver 约 27.614 秒。当前 Tungsten 路径 receiver 为 8.351 秒，约为旧时间的 30.2%。半诚实调用链和普通 GMW 后端没有被 active GMW 替换。

### 8.3 active `psu` 当前结果

active GMW 从第一版到当前版本的同规模变化如下。表中“旧 persistent”仍然每批重新调用 `configure()`，所以对象虽保留却没有真正复用 Stationary PPRF；“当前”才是修复后的真实复用。

| 指标 | 第一版 active | committed-choice AND | 旧 persistent/TMMO | 当前 true-Stationary + arena | 第一版到当前 |
| --- | ---: | ---: | ---: | ---: | ---: |
| receiver time | 119.469 s | 39.632 s | 37.592 s | 30.247 s | -74.7% |
| total communication | 516.027 MB | 417.433 MB | 401.418 MB | 390.852 MB | -24.3% |
| PEQT communication | 172.832 MB | 74.238 MB | 58.223 MB | 47.657 MB | -72.4% |
| final OTE time | 0.154 s | 0.156 s | 0.148 s | 0.151 s | 基本不变 |
| final OTE communication | 48.589 MB | 48.589 MB | 48.589 MB | 48.589 MB | 不变 |
| maximum RSS | 1,524,628 KB | 866,916 KB | 841,764 KB | 683,016 KB | -55.2% |

当前默认 batch `2^13` 的完整结果：

| 指标 | sender | receiver |
| --- | ---: | ---: |
| total time | 29.768 s | 30.247 s |
| total communication | 390.852 MB | 390.852 MB |
| step 2 receiver time | - | 28.782 s |
| step 2 communication | 320.186 MB | 320.186 MB |
| raw SSOPRF communication | 256.048 MB | 256.048 MB |
| OKVS/link communication | 16.481 MB | 16.481 MB |
| authenticated PEQT communication | 47.657 MB | 47.657 MB |
| outer OPRF receiver time | - | 0.859 s |
| outer OPRF communication | 22.077 MB | 22.077 MB |
| final OTE receiver time | - | 0.151 s |
| final OTE communication | 48.589 MB | 48.589 MB |
| union | - | 2,096,452，正确 |

Maximum resident set size 为 683,016 KB。相对本轮开始前的旧 persistent/TMMO 版本，receiver 时间下降约 19.5%，总通信减少 10.566 MB，active PEQT 通信减少 10.566 MB，峰值 RSS 减少 158,748 KB。相对 `soluation.md` 记录的 39.632 秒基线，receiver 时间下降约 23.7%。

当前代码还实测了 true-Stationary batch `2^14`：receiver 约 29.74 秒、总通信 390.125 MB、PEQT 约 46.93 MB、Maximum RSS 735,216 KB。它比 `2^13` 快约 0.51 秒并少约 0.73 MB 通信，但增加约 52 MB 峰值内存。考虑 `2^20` 内存目标以及 `2^18` 上 `2^13` 还略快于 `2^14`，默认选 `2^13`；追求最低 LAN latency 时可显式设 `ONEMALPSU_ACTIVE_PEQT_BATCH_ITEMS=16384` 使用 `2^14`。

`psu_eqote` 的 `2^20` canonical-share 路径也完整通过：sender 29.916 秒、receiver 30.385 秒、总通信 390.978 MB、Step 2 receiver 28.921 秒、active SSPEQT 47.783 MB、tuple EQOTE 0.161 秒、Maximum RSS 611,264 KB，union 为正确的 2,096,452。它和 open-to-P2 的 `psu` 成本接近，说明 root re-randomization 没有形成额外热点。

需要避免错误比较：更早约 28.8 秒的“恶意”数字用的是 raw APRR24 + 普通半诚实 GMW。当前约 30.3 秒包含 one-sided authenticated PEQT/SSPEQT 的真实 choice binding、full-block TMMO、output re-authentication 和逐层 MAC 工作；但完整协议仍因 checked APRR24 correlations 未接入而标为 prototype。

### 8.4 当前瓶颈，按 `2^20` 实测排序

| 路径 | 第一瓶颈 | 证据 | 第二瓶颈 | 非瓶颈 |
| --- | --- | --- | --- | --- |
| `sh_psu` | raw APRR24 + OKVS + semi-honest PEQT 的组合 Step 2 | receiver Step 2 为 8.061 s，占协议时间 96.5%；其中 raw SSOPRF 通信 256.048 MB，占总通信 74.1% | semi-honest PEQT 通信 32.886 MB | value-only EQOTE 0.129 s |
| `psu` prototype | one-sided active PEQT 的 Stationary COT expansion/PPRF、TMMO 和 MAC aggregation | active 与 semi-honest 的 Step 2 时间差约 20.72 s；PEQT 通信 47.657 MB | raw SSOPRF 仍占 256.048 MB，是通信最大项 | outer OPRF 0.859 s；final tuple OTE 0.151 s |

通信最大项不等于 CPU 最大项：active 路径里 raw SSOPRF 仍传 256.048 MB，但相对半诚实新增的时间主要来自 authenticated equality；final OTE 已经只有约 0.15 秒，不值得优先重写。`checked_aprr24/` 的新基础件目前没有进入 `psu`/`sh_psu` 调用链，因此不会解释这两组时间，也没有把半诚实分支拖慢。

当前内存第一瓶颈也不再是 OKVS payload copy。删除 payload/encoding 临时副本后，`psu` 峰值仍为约 667 MiB，说明峰值主要来自每个 active batch 的 Stationary PPRF/COT workspace、libOTe 持有的 `mA/mB` 以及协议仍在生命周期内的输入/tag/share 向量。把 batch 从 `2^14` 降到 `2^13` 已经以约 0.51 秒代价换回约 52 MB；继续压到 600 MB 以下需要缩小或流式化 Silent expansion workspace，而不是再复制/重写 OKVS。

## 9. checked APRR24 的精确现状

当前 `ssoprf.h` 已经改为调用拆层后的 APRR24 evaluator：

```text
G expansion -> key-mult hook -> A -> modulus-conversion hook -> B
```

并设置：

```text
mUseMod2F4Ot = true
```

半诚实和 prototype 路径目前给两个 hook 传空值，因此实际执行仍等价于 raw APRR24 shared-output evaluator。它在诚实执行下功能正确、速度快，但完整 checked backend 尚未接到这两个 hook。

### 9.1 已加入的 C++ checked-correlation 基础件

本次没有引入 Rust。`checked_aprr24/` 已加入并通过同一 Bazel target 编译：

- `f82t.*`：`GF(3^82)=GF(3)[X]/(X^82+2X^2+1)`，two-bitplane 内存表示，17-byte canonical wire encoding；field multiply 已删除每个 two-trit window 的 9-entry table 构造/扫描，改为 masked two-trit accumulation；
- `f82t_context.h`：libOTe generic Silent VOLE 的 field adapter；
- `active_vole.*`：Stationary Silent VOLE，默认 Tungsten，可选 ECC7/ExAcc7，并在扩展后做 masked random-linear field correlation check；新增 persistent receiver/sender session，sender session 内固定一个非零 `Delta`，已配置 capacity 与 SoftSpoken extender state 跨 commit 保留，但 expanded correlations 每批 fresh；
- `packed_fcom.*`：packed F3 commitment，关系为 `tag=key+value*Delta`；新增 persistent prover/verifier session、move-in commit、原地 add/subtract/scale；APRR24 A map 改为 row-major contiguous traversal，并在同一 pass 同时处理 prover value/tag；
- `CheckZero`：不再调用完整 vector opening。P2 在 residual 固定后发送 field challenge，P1 只返回 Horner compression 的 `(z,tau)` 两个 17-byte 元素，P2 检查 `z=0` 且 `tau=K+z*Delta`；因此一个 residual 的 zero-audit payload 从最多约 106 MiB 降为 34 bytes；
- `aprr24_stages.h`：保留原 `G/A/B`，只在论文要求的 key multiplication 和 modulus conversion 两处提供 override。

这些代码是 checked APRR24 的最小增量基础，不改变 `sh_psu` 的 raw 快路径。它们当前已进入同一 C++20/Bazel target，没有引入 Rust。

本轮新增的独立 smoke 不是只验证编译。它实际暴露并修复了三类此前被未接入调用链掩盖的问题：libOTe 输出 vector 未预分配、`F82t` decode/construct 未零初始化、coproto 异步发送引用临时编码 vector。修复后连续 VOLE/FCom session 的相关式和 opening 均通过。

### 9.2 当前仍未闭合的连接

要实现论文指定的 checked path，必须能接触：

```text
G input expansion
role-reversed key multiplication OT messages
A linear map output u1
physical F4BitOt choices/tables
B compression
```

`aprr24_stages.h` 已经暴露这两个边界，但目前还缺少把 FCom state 与实际 role-OT messages、实际 F4 physical choice 连接起来的两个实现。仅把中间 share 事后 commit，不能证明隐藏的 binary codeword `h=G(omega|1)` 与 F3 commitment 是同一个值。

### 9.3 为什么仍保持 fail closed

`paper.md` 给出了 online algebra，并把两类 one-sided authenticated correlations 作为 theorem 的前提。当前 C++ 已实现 F82t/VOLE/FCom 基础层，但尚未实现 correlation generator 中最关键的跨表示绑定：binary `omega/h`、F3 `a` 和 role-OT messages 必须由同一份 authenticated state 导出；`rho` 也必须与实际 F4 choice 共用同一份 authenticated state。缺这两条连接时启用正式 malicious profile 会把 prototype 错标成完整实现，因此 `kMaliciousSender` 继续 fail closed。

### 9.4 剩余模块边界

```text
ssoprf_raw.h
  保留当前 AltModWPrf evaluate 路径

ssoprf_checked.h/.cc
  checked receiver/sender session

auth_f3_corr.h/.cc
  ABHNS-style one-sided F3 authentication and batch check

checked_key_mult.h/.cc
  random-input correlation + role-OT audit + delta correction

checked_mod2_f4.h/.cc
  authenticated rho + eta opening + physical choice rotation/range check
```

checked 路径必须在 OKVS payload 发送前完成所有 checks。半诚实 `ssoprf_raw` 路径继续保留，不能让 checked preprocessing 成本进入 `sh_psu`。

## 10. 构建和已执行验证

### 10.1 构建

```bash
cd /home/lgw/yacl
bazel build --config=one \
  //examples/onemalpsu:onemalpsu_sender \
  //examples/onemalpsu:onemalpsu_receiver
```

最终构建成功。必须写 `--config=one`；只写 `bazel build` 会被顶层 `.bazelrc` 的 `--config=all` 扩展成大量无关 target。

checked correlation 的独立运行验证：

```bash
cd /home/lgw/yacl
bazel build --config=one //examples/onemalpsu:checked_f82t_vole_smoke
./bazel-bin/examples/onemalpsu/checked_f82t_vole_smoke
```

期望输出：

```text
checked F82t VOLE/FCom persistent smoke passed
```

### 10.2 当前验证矩阵

| 场景 | 规模 | 结果 |
| --- | ---: | --- |
| `sh_psu`, Tungsten | `2^20` | 正确 union 2,096,452，8.351 s receiver，345.438 MB，576,960 KB max RSS |
| `psu`, active GMW, Tungsten, batch `2^13` | `2^20` | 正确 union 2,096,452，30.247 s receiver，390.852 MB，683,016 KB max RSS |
| `psu_eqote`, active GMW, Tungsten, batch `2^13` | `2^20` | 正确 union 2,096,452，30.385 s receiver，390.978 MB，611,264 KB max RSS |
| `psu`, active GMW, Tungsten, batch `2^14` | `2^20` | 正确 union 2,096,452，约 29.74 s receiver，390.125 MB，735,216 KB max RSS；速度优先可选 |
| `psu_eqote`, active GMW | `2^16` | 正确 union 130,372，2.264 s receiver |
| `psu_eqote`, persistent active GMW, forced multi-batch | `2^10` | 正确 union 1,348；验证同一 lane 连续 batch |
| `psu`, active root opening | `2^10` | 正确 union 1,348 |
| `sh_psu` with legal element 0 | 小规模 | validity marker 正确保留 0 |
| KOS one-call path | 小规模 | 正确；extension 不再跨 batch 重启 |
| checked F82t VOLE/FCom persistent smoke | `1024` 后接 `257` | 两批 relation 正确，session `Delta` 不变；commit、zero check、opening 通过 |

最后执行：

```bash
git diff --check
```

用于检查当前 patch 的空白/冲突标记；不执行无关格式化或全仓测试。

## 11. 当前剩余工作，按真实优先级

### P0：闭合 checked APRR24

1. 在现有 C++ F82t/VOLE/FCom 上实现 binary/F3 authenticated correlation 的跨表示绑定；
2. 把 `(omega,a,b)` 和 role-OT message audit 接到 key-mult hook；
3. 实现 `delta` affine correction并同步更新 FCom state；
4. 把 authenticated `rho`、`eta` opening 和 physical F4 table rotation 接到 modulus hook；
5. 物理 choice 3 做 range check，entry 3 使用独立 dummy；
6. checked backend checks 完成后才允许发送 OKVS；
7. 启用 `SecurityProfile::kMaliciousSender`。

### P1：active GMW 剩余瓶颈

persistent lane、同一 `Delta`、真实 Stationary PPRF/base-correlation reuse、flat material arena、wire view、128-item transpose、融合 MAC 和 `2^13/2^14` 实测已经完成。当前 active `2^20` 的主要 CPU 成本仍是约 1.92 亿个 malicious Stationary COT 的扩展/PPRF/TMMO，以及逐层 GF(2^128) MAC 聚合。还能继续做但未在本轮扩大 diff 的项是：

- 将 P2 output-mask share 和仍需物化的 flat choice bits进一步直接消费，减少 `material.share` 的剩余写入；
- 把 packed send/recv buffer 变成 lane-owned scratch，减少每层分配；
- 评估 output correction 与下一层 eta opening 的安全顺序合并；
- 增加 preprocessing / TMMO / MAC kernel 的独立计时器，而不是只看整个 PEQT 阶段。

### P2：工程项

- Baxos cache-sized bin 选择已实现；仍需让 CLI 显式选择 Baxos 后再做 `2^12..2^15` microbenchmark；
- AVX2 core 和 AVX-512 BandOKVS target 分离；
- CPU feature 检查扩展到实际使用的 F/BW/VL/DQ；
- 修复重复 symbol 后删除 `--allow-multiple-definition`；
- `uint128_t <-> block` 的 SSOPRF API 边界仍有整向量 copy；active PEQT 的输入 matrix copy 已用 `transpose128` 直接 bit-slice 消除。

## 12. 当前可使用命令

半诚实快速分支：

```bash
./run_onemalpsu.sh sh_psu 20 20 1
```

active SSPEQT + Silent tuple EQOTE 原型：

```bash
./run_onemalpsu.sh --ote-backend=silent psu_eqote 20 20 1
```

active PEQT open-to-P2 + Silent tuple OTE 原型：

```bash
./run_onemalpsu.sh --ote-backend=silent psu 20 20 1
```

ECC7 对照：

```bash
ONEMALPSU_SILENT_CODE=ecc7 \
  ./run_onemalpsu.sh --ote-backend=silent psu_eqote 16 16 1
```

强制各内部并发也为 1 的复现实验：

```bash
env OMP_NUM_THREADS=1 \
  ONEMALPSU_PEQT_PARALLEL_BATCHES=1 \
  ONEMALPSU_PEQT_GMW_THREADS=1 \
  ONEMALPSU_OPRF_THREADS=1 \
  ONEMALPSU_SILENT_CODE=tungsten \
  ./run_onemalpsu.sh --ote-backend=silent psu_eqote 20 20 1
```

最终状态必须这样理解：`sh_psu` 是保留且已优化的半诚实实现；`psu`/`psu_eqote` 已经使用真正的 one-sided authenticated GMW 和 malicious tuple OT，但因为 SSOPRF 仍是 raw APRR24，完整恶意 theorem 仍差 checked APRR24 这一层，代码也据此继续使用 prototype 标签。
