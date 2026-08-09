# OneMalPSU 最终实现、编码、OT、后端与实验现状

更新时间：2026-08-08  
工作目录：`/home/lgw/yacl/examples/onemalpsu`  
协议依据：`paper.md`、`soluation.md`  
实验基准规模：`n=2^20`，统计安全参数 `lambda=40`，双方各 1 个 CPU core

## 1. 最终方案

当前最终方案明确保留三个互不覆盖的分支：

| 命令 | SSOPRF | equality | 最终传输 | 用途 |
| --- | --- | --- | --- | --- |
| `psu` + `--security=malicious-sender` | checked ordered APRR24 | indexed malicious RsOPRF，结果只由 P2 恢复 | tuple OTE | Figure 13，最终的明文 equality 方案 |
| `psu_eqote` + `--security=malicious-sender` | checked ordered APRR24 | 完整 128-bit comparison value 的 indexed hash，再对 64-bit tags 做 one-sided authenticated GMW | tuple EQOTE | Figure 14，共享 equality 方案 |
| `sh_psu` + `--security=semi-honest` | raw APRR24 | 完整 128-bit comparison value 的 indexed hash，再对 64-bit tags 做 semi-honest GMW | 半诚实 EQOTE | Figure 19，完整保留的半诚实分支 |

`psu` 不执行 Boolean GMW。`psu_eqote` 不再先运行 equality RsOPRF，而是把完整
128-bit `a_i,b_i`、fresh session id、批长度和全局坐标一起哈希为 64-bit indexed
tags，再只对 tags 执行 active Boolean GMW。原始 128-bit `a_i,b_i` 不直接进入
active GMW。半诚实分支使用相同 indexed hash，但 tag 比较使用非认证 GMW。

正式 malicious profile 使用：

```text
SecurityProfile::kMaliciousSender
SsoprfBackend::kAprr24OneSidedChecked
PeqtBackend::kOneSidedAuthenticatedGmw
```

`PeqtBackend` 只决定 indexed tags 后面的共享比较使用 active 还是 semi-honest
GMW。半诚实 profile 仍只允许 raw APRR24 与 semi-honest GMW，不会进入 checked
或 active 后端。open-output PEQT 使用 indexed RsOPRF；shared-output SSPEQT 使用
indexed public hash 加 GMW，不重复运行一个不能直接产生 XOR shares 的 RsOPRF。

## 2. `psu` 的完整数据流

### 2.1 外层 OPRF

P2 启动 fresh malicious-receiver-secure RsOPRF sender state。P1 对随机排列后的
有序 `x_i` 查询，获得 `x'_i`；P2 对 `Y` 本地求值得到 `Y'`。最终 tuple
验证仍使用完整 128-bit `x'_i`，没有截断。

### 2.2 checked ordered APRR24 SSOPRF

P1 以有序 `x'_i` 为查询，P2 持有 fresh 完整 `AltModPrf::KeyType`。两方输出
`s1_i,s2_i`，后续所有数组继续使用同一全局坐标。

当前 checked backend 已接入 SecureJoin evaluator 暴露的两个 stage override：

```text
input_correlation
modulus_conversion
```

input stage 生成 fresh `omega`，运行 role-reversed key multiplication，发送
`delta=x XOR omega` 并对 F3 shares 施加仿射 correction。modulus stage复用
SecureJoin 的 physical F4 correlation，并用 packed F64 FCom 对 `u1`、物理
choice 对应的 `rho` 以及 `eta=u1-rho` opening 做认证处理。F64 元素使用两个
64-bit trit bit-plane，wire encoding 为 13 bytes；固定域乘法和压缩路径包含
AVX-512 batch 实现。

所有 checked stage 都在 P2 发送协议 OKVS 之前完成。raw APRR24 函数仍单独
保留，半诚实分支没有被改成 checked 路径。

### 2.3 协议 OKVS

P2 编码：

```text
y' -> F_sso(k_sso, y')
```

P1 对同一有序 `x'_i` 解码并计算：

```text
a_i = Decode(P, x'_i) XOR s1_i
b_i = s2_i
```

这里的 `a_i,b_i` 都是完整 128 bit。

### 2.4 indexed malicious RsOPRF equality

P2 采样 fresh 128-bit `sid_eq`。每个输入使用固定 56-byte canonical record：

```text
8 bytes   domain = "IdxEqIn1"
16 bytes  sid_eq, little endian
8 bytes   n, little endian
8 bytes   global zero-based index i, little endian
16 bytes  full a_i or b_i, little endian
```

然后计算：

```text
alpha_i = Blake3_128(input_record(a_i))
beta_i  = Blake3_128(input_record(b_i))
```

P1 是本仓库 RsOPRF 的 malicious receiver，得到 `u_i`；P2 是 sender，用同一
sender state 本地计算 `v_i`。tag record 仍为 56 bytes，只把 domain 改为
`"IdxEqTg1"`，value 字段放完整 128-bit `u_i` 或 `v_i`。tag 为 BLAKE3 digest
前 `w/8` bytes。

默认：

```text
w = 64
```

也可显式使用 `--equality-tag-bits=80`。在单次 `n=2^20` 实验中，64-bit tag
的 union bound 为 `n*2^-64 = 2^-44`，满足论文的 40-bit statistical target；
长期多会话数据可选 80 bit。

P1 一次发送固定长度 `n*w/8` tag vector。P2 本地比较得到 `e_i`，不向 P1
返回结果。长度错误或 tag mismatch 只把相应结果视为 0，不触发选择性 abort；
后续仍执行完整 n-slot OTE。

### 2.5 shared indexed equality

`psu_eqote` 和 `sh_psu` 不发送 P1 tag vector。两方分别把本地 tag packed 到
`uint128_t` 的低 `w` bits，然后运行 equality tree：

```text
P2 -> P1: fresh sid_eq
P1: tau1_i = Trunc_w BLAKE3("IdxEqSh1" || sid_eq || n || i || full a_i)
P2: tau2_i = Trunc_w BLAKE3("IdxEqSh1" || sid_eq || n || i || full b_i)
compare(tau1_i, tau2_i) -> <e_i>1 XOR <e_i>2
```

恶意 Figure 14 使用 one-sided authenticated GMW；半诚实 Figure 19 使用同一
64-bit tag circuit 的 semi-honest GMW。两条路径都把 canonical XOR shares
直接交给 EQOTE，不重构 `E`。恶意 P1 可以向 authenticated GMW 提交任意 tag；
这只允许压制真实 equality，而在非成员坐标产生 1 仍需要猜中 P2 隐藏的 64-bit
tag。fresh `sid_eq` 和全局 `i` 防止跨会话、跨坐标复用。

### 2.6 tuple OTE 与本地验证

P1 的有效 branch 包含：

```text
(x_i, x'_i, s1_i)
```

P2 对收到的候选 tuple 同时检查：

```text
F_outer(k_outer, item) == outer_tag
share XOR s2_i == F_sso(k_sso, outer_tag)
```

失败只在 P2 本地丢弃，不 abort、不回传。通过的 item 与 Y 合并得到 union。

## 3. OKVS 后端现在全链路统一

命令行只有一个 OKVS 选择，默认是 RR22：

| 参数 | 论文名称 | 实现 |
| --- | --- | --- |
| `--okvs-backend=baxos` | RR22 | Baxos/Paxos，默认 |
| `--okvs-backend=bandokvs` | BPSY23 | AVX-512 BandOKVS |

对于 open-output `psu`，该选择同时控制三处，而不是只控制协议主 OKVS：

1. `Y' -> SSOPRF value` 的协议 OKVS；
2. 外层 RsOPRF 内部的 OKVS；
3. indexed equality RsOPRF 内部的 OKVS。

对于 shared-output `psu_eqote`，不存在第 3 个 equality RsOPRF OKVS；后端选择
控制协议 OKVS 和 outer RsOPRF OKVS。`sh_psu` 没有 outer OPRF，因此只切换协议
OKVS。每个论文变体的 LAN/WAN 运行都保持同一条数据流，只改变网络参数。

RsOPRF 内增加了本地 `RsOprfOkvs` abstraction。RR22 保持原 RsOPRF Baxos
流程。BPSY23 使用：

```text
m = ceil(1.03*n)
band_length = min(180, m)
allocated encoding length = m + 64 blocks
```

receiver 在公开 layout seed 固定后先完成 encoding；失败时最多用 32 个 fresh
seed 重试，成功后才发送 seed并启动对应长度的 VOLE。sender 的 local eval 和
receiver 的 solve 使用同一个 backend、seed、encoding length。

## 4. RsOPRF 来源与依赖边界

没有新增外部仓库、运行时库或系统依赖。RsOPRF 源码已经本地放在：

```text
volePSI/RsOprf.h
volePSI/RsOprf.cpp
volePSI/RsOprfOkvs.h
volePSI/Paxos.h
volePSI/PaxosImpl.h
```

两个二进制直接编译这些源码。BPSY23 使用仓库内的
`bandokvs/band_okvs.h`，RR22 使用仓库内的 Baxos/Paxos 实现。没有在运行时
访问另一份 RsOPRF 工程。

RsOPRF 的 receiver 和 sender 都设置 `mMalicious=true`。open-output 路径中的
外层 OPRF 与 indexed equality 使用两个不同地址和两个 fresh session：

```text
outer RsOPRF       127.0.0.1:13004
indexed equality  127.0.0.1:13005
```

## 5. OT 与相关性实际使用情况

| 阶段 | 当前 primitive |
| --- | --- |
| outer/open indexed RsOPRF | malicious Silent VOLE + 所选 RR22/BPSY23 OKVS |
| checked APRR24 key multiplication | SecureJoin role-reversed Silent OT/correlation |
| checked modulus conversion | SecureJoin physical F4BitOt + packed F64 authenticated correction/opening |
| `psu_eqote` indexed tag GMW | malicious Stationary Silent COT，用于 64-bit tag 的 authenticated masks/cross terms/output authentication |
| `psu` final OTE | 一次 malicious Stationary Silent ROT extension，随后按 `2^15` streaming tuple ciphertext（默认 `silent`），或显式 KOS |
| `psu_eqote` final EQOTE | 一次 malicious Stationary Silent ROT extension，随后按 `2^15` streaming tuple ciphertext（默认 `silent`），或显式 KOS |
| shared indexed hash | BLAKE3 对完整 128-bit value 加 `sid/n/global-index` 域分离，不使用 OT/VOLE |
| `sh_psu`/半诚实扩展 equality | 一次 semi-honest Stationary Silent triple pool，按 `2^15` 切片比较 64-bit indexed-hash tags |
| `sh_psu` final EQOTE | 一次 SoftSpoken OT extension，随后按 `2^15` streaming ciphertext |
| PSI/Card-sum/Card-secret-sharing chosen OT | 一次 SoftSpoken OT extension，随后按 `2^15` streaming ciphertext |

Silent OT compression code 默认是 Tungsten；环境仍允许显式选择 ECC7/ExAcc7。
Stationary 指噪声分布/持久状态，Tungsten/ECC7 指 compression code，两者不是
同一个参数。

## 6. active GMW 的保留范围

`psu_eqote` 仍使用 one-sided authenticated Boolean GMW，但输入是完整 128-bit
comparison value 的 indexed hash 派生的固定长度 tag：

```text
w = 64（默认）或 80（显式长会话配置）
```

默认 64-bit equality tree 每个坐标有 63 个 AND。input masks、AND openings 和
root shares 都维持 canonical authentication；输出不打开，交给 EQOTE 使用。
完整 128-bit `a_i,b_i` 只进入 indexed hash，不进入 GMW。

当前 active material generator 仍是每个 AND 3 个 malicious COT，而不是尚未
落地的 `2 COT/AND + batch sacrifice` 版本。在 `n=2^20,w=64` 时精确计数为：

```text
authenticated input masks = 64*n  =  67,108,864
authenticated root masks  =  1*n  =   1,048,576
AND gates                  = 63*n  =  66,060,288
AND material               = 3*63*n = 198,180,864 COT
total malicious COT        = 254*n = 266,338,304
```

因此删除 shared equality RsOPRF 主要减少 22.077 MiB 通信，只能节省不到 1 秒；
它不会消除 active GMW 的 2.663 亿个 COT。Figure 14 仍比 Figure 13 多约 28 秒，
不是旧 GMW 或旧 RsOPRF 被重复执行，而是上述 authenticated material 的真实成本。

`psu` 的 `EqualityOutputMode::OpenToP2` 已不进入这条 active GMW 路径，因而
不会再为 Figure 13 生成约 2.58 亿个 malicious COT。代码没有删除 active
GMW，因为 Figure 14 仍需要 XOR-shared equality。

## 7. 半诚实分支没有被删除或替换

`sh_psu` 仍是独立半诚实分支，当前调用：

```text
raw APRR24 SSOPRF
full-value indexed hash
peqt::RunSemiHonestGmw(64-bit local tags)
半诚实 SoftSpoken final transfer
```

它不运行 checked APRR24，也不运行 one-sided active GMW。`SecurityProfile`
gating 会拒绝把半诚实 profile 与恶意后端混用。共享分支的 indexed hash 是本地
BLAKE3，不会把半诚实分支改成恶意 RsOPRF 分支。

半诚实 equality 的逻辑 batch 仍为 `2^15`，但不再为 32 个 batch 分别创建
socket、base OT 和 Silent triple generator。现在整次 equality 只建立一个
Stationary Silent triple pool，再把 fresh triple spans 顺序切给每个 GMW batch；
最终 EQOTE 同样只做一次全长 SoftSpoken extension，密文仍按 `2^15` 流式发送。
这不改变 raw APRR24、equality circuit、choice bit 或输出语义。

实验脚本对 Figure 19 仍显式传：

```text
protocol=sh_psu
security=semi-honest
```

## 8. 当前实测

### 8.1 `n=2^20`，RR22，1 core/party

indexed equality 接入后的目标规模单次测量：

| 指标 | sender | receiver |
| --- | ---: | ---: |
| total time | 12.4844 s | 12.9737 s |
| indexed equality RsOPRF | 0.9637 s | 1.2267 s |
| checked SSOPRF | 10.0475 s | 9.9098 s |
| total communication | 518.021 MiB | 518.021 MiB |

替换前 open active GMW equality 约 28.5 秒；该次总时间约 40.1 秒。indexed
equality 替换后 LAN 总时间约 13.0 秒，减少约 27 秒。当前 Figure 13 的主要
时间瓶颈已经回到 checked SSOPRF，而不是 equality。

最初的 Silent tuple OTE 虽然 ciphertext batch 已是 `2^15`，但每个 batch 都
重新运行一次 Silent OT extension 并打开新 socket。`n=2^20` 时这意味着 32 次
extension。当前实现改成：

```text
一次生成 n 个 malicious ROT keys
一次发送 n-bit choice correction
保持同一 socket
tuple ciphertext 仍按 2^15 streaming
```

它不改变 OT 数、choice、tuple binding、ciphertext batch size 或安全语义，只
去掉 31 次重复 setup/交互。通信从 518.307 MiB 降到 518.021 MiB。

同一机器和协议设置的单次复测：

| 网络 | 旧实现 | 优化后 | 优化后 OTE | 工程下限 |
| --- | ---: | ---: | ---: | ---: |
| LAN | 13.0189 s | 12.9737 s | 0.1896 s | 约 13.0 s |
| 200 Mbps, 20 ms | 40.8886 s | 35.9733 s | 2.6343 s | 约 34.7 s |
| 100 Mbps, 20 ms | 61.8937 s | 56.6517 s | 4.5733 s | 约 56.5 s |

工程下限按 `LAN computation + communication/bandwidth` 计算，而不是只用
`communication/bandwidth`。该协议各阶段主要串行，518.021 MiB 在 200 Mbps
和 100 Mbps 下的纯传输时间约为 21.7 秒和 43.5 秒，再加约 13.0 秒 LAN
计算。因此优化后 200/100 Mbps 只比可解释下限高约 1.3/0.2 秒，WAN 表现正常。

这些是针对最终二进制的单次目标规模检查。正式 3 次重复中位数如下：

| OKVS | LAN | WAN 200 Mbps | WAN 100 Mbps | communication |
| --- | ---: | ---: | ---: | ---: |
| RR22/Baxos | 13.0470 s | 34.9954 s | 56.2117 s | 518.021 MiB |
| BPSY23/BandOKVS | 13.2694 s | 35.0339 s | 56.0417 s | 503.102 MiB |

因此单次检查与正式中位数一致；BPSY23 把通信量再降低 14.919 MiB，但两种后端
在该机器上的总时间接近。

### 8.2 Figure 14 `psu_eqote` 的目标规模复测

2026-08-08 移除共享路径中冗余的 equality RsOPRF 后，RR22、双方各 1 core、
64-bit tag、`2^15` batch 的单次 LAN 结果：

| 指标 | sender | receiver |
| --- | ---: | ---: |
| total time | 41.2273 s | 41.7317 s |
| step2 time | 40.2515 s | 40.1642 s |
| total communication | 536.142 MiB | 536.142 MiB |
| checked SSOPRF communication | 396.647 MiB | 396.647 MiB |
| indexed-hash active tag comparison communication | 48.1974 MiB | 48.1974 MiB |
| final EQOTE time | 0.1828 s | 0.1832 s |

该结果是 `full 128-bit value -> indexed hash -> 64-bit tag -> active shared
comparison`。相对中间版本的 558.219 MiB，移除 equality RsOPRF 后减少
22.077 MiB；但时间只从 41.9188 秒降到 41.7317 秒，因为当前时间主项仍是
authenticated tag-GMW 的相关性生成，而不是约 1 秒量级的 equality RsOPRF。

正式 3 次重复中位数如下：

| OKVS | LAN | WAN 200 Mbps | WAN 100 Mbps | communication |
| --- | ---: | ---: | ---: | ---: |
| RR22/Baxos | 40.2688 s | 79.5570 s | 104.4890 s | 536.142 MiB |
| BPSY23/BandOKVS | 46.6576 s | 82.4750 s | 104.1580 s | 526.464 MiB |

### 8.3 半诚实 `sh_psu` 的目标规模复测

旧实现对 `n=2^20` 的 32 个 `2^15` PEQT batch 各自生成约 400 万个 Silent
triples，并各自建立 socket。当前实现只生成一次完整 triple pool，通信从
353.923 MiB 降为 348.683 MiB；最终 SoftSpoken EQOTE 也只扩展一次。

下面第一组是接入 indexed equality 之前的历史数据，只用于说明 persistent
triple pool 的收益：

| 网络 | 旧 receiver total | 当前 receiver total | 当前 PEQT/step2 | 当前 EQOTE |
| --- | ---: | ---: | ---: | ---: |
| LAN | 10.0627 s | 8.3886 s | 8.1248 s | 0.1047 s |
| 200 Mbps, 20 ms | 42.3130 s | 32.3169 s | 29.9337 s | 2.2268 s |
| 100 Mbps, 20 ms | 未作为最终数据保留 | 46.2979 s | 42.2183 s | 3.9138 s |

这些数值是在公共后端修改后的目标规模检查，不是正式三次中位数。`2^15`
造成 32 个 Boolean GMW 在线 batch；它们当前在同一 socket 上顺序执行。曾尝试
把不同 batch 的同层 coroutine 直接并发到同一 socket，但 `n=2^16` 两批端到端
检查发现 equality share 错误，因此该错误实现已撤销，没有进入当前代码或实验。

下面是曾接入 shared equality RsOPRF 的中间版本数据，只用于解释该冗余阶段的
成本，不属于最终实现：

| 指标 | sender | receiver |
| --- | ---: | ---: |
| total time | 9.5932 s | 9.7644 s |
| step2 time | 9.4516 s | 9.4662 s |
| total communication | 371.794 MiB | 371.794 MiB |
| raw SSOPRF communication | 256.048 MiB | 256.048 MiB |
| indexed equality + semi-honest tag GMW communication | 54.8206 MiB | 54.8206 MiB |
| final EQOTE time | 0.1404 s | 0.1420 s |

最终实现已删除 shared equality RsOPRF，改为 full-value indexed hash 后再进入
同一个 semi-honest tag-GMW。`n=2^12` 的 RR22/BPSY23 端到端回归分别为
0.0792062 秒/1.56905 MiB 和 0.0783131 秒/1.5519 MiB，union size 均为 7492。
最终 `n=2^20` 的 3 次重复中位数如下；上述 9.7644 秒和旧 WAN 数字仅保留为
实现演化记录，不能替代下表。

| OKVS | LAN | WAN 200 Mbps | WAN 100 Mbps | communication |
| --- | ---: | ---: | ---: | ---: |
| RR22/Baxos | 10.3251 s | 33.1589 s | 47.5843 s | 349.718 MiB |
| BPSY23/BandOKVS | 10.3878 s | 33.2484 s | 47.3397 s | 345.282 MiB |

### 8.4 两种全链路 OKVS 的小规模回归

`n=2^12`、LAN、1 core/party、64-bit tag：

| 全链路后端 | receiver total | communication | union size |
| --- | ---: | ---: | ---: |
| RR22/Baxos | 0.1346 s | 3.33541 MiB | 7492 |
| BPSY23/BandOKVS | 0.1293 s | 3.28396 MiB | 7492 |

这两次是 Figure 13 open-output 回归，同时切换协议 OKVS、outer RsOPRF OKVS
和 open indexed-equality RsOPRF OKVS，并通过完整 tuple validation。共享分支
另行完成 RR22/BPSY23 回归，不存在 equality RsOPRF OKVS。

### 8.5 open-output WAN 收尾修复

第一轮正式矩阵在 Table 4 `PSI-CA / n=2^20 / WAN 200 Mbps` 暴露了一个链路
收尾问题。P1 完成 RsOPRF 后使用 `SendAsync` 发送最后的 8 MiB equality tag
vector，并在异步发送完成前退出进程；P2 在 RsOPRF sender 结束后才开始接收该
vector，因此等待 10 分钟后超时。带阶段时间戳的复现中，P1 在 15.070 秒提交
异步发送并于 15.072 秒结束，P2 到 15.249 秒才进入 tag receive，第一处错误
边界由此确定。

修复仅将最终 tag vector 改为 blocking `Context::Send`。消息内容、长度、协议
轮次、tag 定义和通信量不变；P1 只是在返回前等待这条协议消息真正完成。同一
`n=2^20 / WAN 200 Mbps` 点修复后在 15.6671 秒完成，双方正常退出。

这项修改会影响所有 open-output equality 的实际计时。因此正式结果中已失效并
重新运行 Table 2 Figure 13 的 30 个点和 Table 4 第一轮已完成的 7 个点；不调用
该发送函数的 Figure 14、Table 3 和 Figure 15 shared-output 结果保留。环境文件
记录了修复时间、修改文件 hash、两方二进制 hash 和精确失效范围。

## 9. 正式重跑矩阵

最终矩阵脚本只有：

```text
run_paper_experiments.sh
```

默认设置：

```text
192 time points
3 repetitions per point
576 protocol executions
52 required communication entries
1 core per party
equality batch = 2^15
OTE ciphertext batch = 2^15
lambda = 40
indexed tag = 64 bit
OTE backend = silent
```

CSV 分开写入：

```text
table2.csv
table3.csv
figure15.csv
table4.csv
table5.csv
table6.csv
table7.csv
table8.csv
```

CSV 每个 time point 只有一行，`time_s` 和 LAN `communication_mb` 是三次运行
的中位数。WAN 与 Figure 15 不重复记录通信量。原始 trial 只写入 `logs/`，不会
膨胀 CSV。

本轮正式输出目录：

```text
results/paper_rerun_final_20260808
```

断点记录：

```text
results/paper_rerun_final_20260808/.completed.tsv
```

同一命令再次执行会跳过已完成 point：

```bash
./run_paper_experiments.sh --runs 3 \
  --output-dir results/paper_rerun_final_20260808 \
  --party-threads 1 --ote-backend silent \
  --case-timeout 1800 --pause 1 --network-mode auto --fail-fast
```

Table 2 明确运行 Figure 13/14 × RR22/BPSY23；Table 3 运行 Figure 19 ×
RR22/BPSY23。Figure 15 当前按实验配置固定为 Figure 14 `psu_eqote` + RR22 和
Figure 19 `sh_psu` + RR22。Table 8 固定 RR22。环境、二进制 hash、线程预算和
网络参数记录在 `environment.txt`。

公共优化覆盖关系如下：

| 论文位置 | 实际复用的优化后端 |
| --- | --- |
| Table 2 Figure 13 | indexed RsOPRF equality + 单次 malicious Silent OTE |
| Table 2 Figure 14 / Figure 15 malicious | full-value indexed hash + persistent authenticated tag-GMW + 单次 malicious Silent EQOTE |
| Table 3 / Figure 15 semi-honest | full-value indexed hash + 单次 semi-honest tag triple pool + 单次 SoftSpoken EQOTE |
| Table 4 PSI-CA | indexed RsOPRF open equality，无最终 OT |
| Table 5 PSI | indexed RsOPRF open equality + 单次 SoftSpoken chosen OT |
| Table 6 Card-sum | indexed RsOPRF open equality + 单次 SoftSpoken chosen OT |
| Table 7 Card-secret-sharing | indexed RsOPRF open equality + 单次 SoftSpoken chosen OT |
| Table 8 EMQRPMT | checked SSOPRF + indexed RsOPRF open equality |
| Table 8 ESSMQRPMT | checked SSOPRF + full-value indexed hash + persistent one-sided authenticated tag-GMW |

## 10. 当前瓶颈与后续数据解释

Figure 13 的 open equality 已经不是时间瓶颈。`n=2^20` 下，当前主要瓶颈是：

1. checked APRR24 SSOPRF，约 10 秒且通信约 396.6 MiB；
2. outer RsOPRF 约 1 秒量级；open-output Figure 13 另有约 1 秒的 indexed RsOPRF；
3. tuple OTE，LAN 下约 0.2 秒、200 Mbps 下约 2.6 秒、100 Mbps 下约 4.6 秒；
4. BPSY23 的 RsOPRF receiver 为了安全重试 layout seed，会先完成 encode 再启动
   VOLE；正式 `n=2^20` Figure 13 为 13.2694/35.0339/56.0417 秒，通信
   503.102 MiB。

Figure 14 仍包含 active tag-GMW，因此不能用 Figure 13 的约 13 秒估计它。WAN 下
也不能只用 `communication/bandwidth` 估算总时间，至少还要加 LAN 计算时间；
outer RsOPRF、checked SSOPRF、active tag-GMW 和 OT 的交互轮次还会带来少量 RTT
开销；shared-output 路径不再含 equality RsOPRF。
新脚本保证同一个协议变体在 LAN/WAN 只改变 `tc` 网络参数，不改变 batch、
线程、后端或集合生成设置。

## 11. 关键源码位置

```text
protocol.cc / protocol.h                 profile gating 与完整流程
indexed_oprf_equality.cc/.h              open indexed RsOPRF / shared indexed hash
oprf.h                                   本地 RsOPRF wrapper
volePSI/RsOprf.cpp/.h                    RsOPRF protocol
volePSI/RsOprfOkvs.h                     RR22/BPSY23 backend selection
ssoprf.h                                 raw/checked APRR24 dispatch
checked_aprr24/checked_backend.cc/.h      APRR24 两个 checked hook
checked_aprr24/checked_mod3_ot_f64.cc/.h  physical F4 committed conversion
checked_aprr24/packed_f64_fcom.cc/.h      packed F64 authentication
GMW/OneSidedActiveGmw.cpp/.h              psu_eqote active equality
peqt.h                                   equality mode dispatch
ote.h / tuple_rote.h                     final OTE/EQOTE
run_paper_experiments.sh                  192-point resumable runner
```

## 12. 最小构建与单次运行命令

构建：

```bash
cd /home/lgw/yacl
bazel build --config=one \
  //examples/onemalpsu:onemalpsu_sender \
  //examples/onemalpsu:onemalpsu_receiver
```

Figure 13，默认 RR22：

```bash
cd /home/lgw/yacl/examples/onemalpsu
./run_onemalpsu.sh --security=malicious-sender \
  --okvs-backend=baxos --ote-backend=silent \
  --equality-tag-bits=64 psu 20 20 1
```

Figure 13，BPSY23：

```bash
./run_onemalpsu.sh --security=malicious-sender \
  --okvs-backend=bandokvs --ote-backend=silent \
  --equality-tag-bits=64 psu 20 20 1
```

Figure 14：

```bash
./run_onemalpsu.sh --security=malicious-sender \
  --okvs-backend=baxos --ote-backend=silent psu_eqote 20 20 1
```

半诚实 Figure 19：

```bash
./run_onemalpsu.sh --security=semi-honest \
  --okvs-backend=baxos sh_psu 20 20 1
```

## 13. 正式矩阵完成状态与最终验证

正式矩阵于 2026-08-09 15:49 CST 完成。最终状态是：

```text
time points          = 192 / 192
protocol executions  = 576 / 576
communication items  = 52 / 52
failed executions    = 0
runs per point       = 3
aggregation          = median
```

各文件的数据行数为：

| 文件 | 数据行 |
| --- | ---: |
| `table2.csv` | 60 |
| `table3.csv` | 30 |
| `figure15.csv` | 36 |
| `table4.csv` | 9 |
| `table5.csv` | 9 |
| `table6.csv` | 9 |
| `table7.csv` | 9 |
| `table8.csv` | 30 |

提交前对结果执行了完整的只读复核：

1. 192 个 `.completed.tsv` case id 与 192 行 CSV 一一对应，无重复、缺失或孤立行；
2. 逐份读取 576 个 trial 日志，每份都恰有一个 sender completion 和一个 receiver
   completion；
3. 每个 trial 的 protocol、security profile、OKVS backend、1-core 设置、Tungsten
   Silent code 和 64-bit equality tag 都与矩阵一致；
4. PSU 三条路径的 union size 都等于 `2*n-700`；PSI/PSI-CA/Card-sum/EMQRPMT
   的 intersection 都等于 700；Card-secret-sharing 的 share count 都等于 `n`；
5. 从三份原始 trial 重新计算 `max(sender_time, receiver_time)` 的中位数，与 CSV
   的 `time_s` 完全一致；sender/receiver 通信量一致，52 个 LAN 通信项与 CSV
   完全一致；
6. Tables 2--8 的时间随 `n` 单调增长；所有 Table 2/3 点都满足
   `LAN < WAN200 < WAN100`；Figure 15 的时间随 RTT 和 loss 单调增加、随 bandwidth
   单调下降；
7. 自动检查最终报告 `problems=0`。最大的相对 trial 波动出现在 `n=2^12` 的
   39 ms PSI 点，为 17.51%，属于极短任务的调度噪声；`n=2^20` 的最大相对波动
   为 5.44%。

`n=2^20` 的扩展与模块结果为：

| 论文位置 | LAN | WAN 200 Mbps | WAN 100 Mbps | communication |
| --- | ---: | ---: | ---: | ---: |
| Table 4 PSI-CA | 2.28953 s | 15.3967 s | 27.7764 s | 307.042 MiB |
| Table 5 PSI | 2.46319 s | 17.9099 s | 32.1199 s | 347.051 MiB |
| Table 6 Card-sum | 2.99793 s | 18.5471 s | 32.8017 s | 347.051 MiB |
| Table 7 Card-secret-sharing | 2.95716 s | 18.4070 s | 32.7015 s | 347.051 MiB |
| Table 8 EMQRPMT | 10.6889 s | 29.9787 s | 48.1318 s | 447.641 MiB |
| Table 8 ESSMQRPMT | 37.7990 s | 73.0124 s | 92.3516 s | 465.761 MiB |

最终瓶颈也由正式数据确认：

* Figure 13 的 indexed equality 不再是主项；RR22 的 13.0470 秒中，checked
  SSOPRF 约为 9--10 秒并产生 396.647 MiB 通信；
* Figure 14 的 40.2688 秒中，step 2 为 38.7698 秒。相对 EMQRPMT 的
  10.6889 秒，ESSMQRPMT 增加 27.1101 秒，增量主要来自 one-sided authenticated
  tag-GMW，而不是 RsOPRF 或最终 EQOTE；
* Figure 19 的 10.3251 秒几乎全部位于 SSMQRPMT/PEQT step 2；最终 EQOTE 只有
  约 0.12 秒；
* Figure 13 的 518.021 MiB 在 200/100 Mbps 下对应约 21.7/43.5 秒纯传输，正式
  34.9954/56.2117 秒与 LAN 13.0470 秒叠加后的工程下限一致，没有额外的异常停顿。

远程发布只需要八个 CSV、`environment.txt`、`.completed.tsv` 和结果 README。
逐 trial 日志与 runner 日志只作为本机审计材料保留，不作为论文表格的输入，也
不提交到仓库。
