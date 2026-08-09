\documentclass[letterpaper,twocolumn,10pt]{article}
\PassOptionsToPackage{table}{xcolor}
\usepackage{usenix/usenixsecurity2027_latex_templates/usenixsecurity2027_latex_templates/usenix}

% --- 1. 基础数学与字体 ---
\usepackage{amsmath, amssymb, amsthm}
\usepackage{pifont} % 用于 \ding 符号

% --- 2. 图像与绘图 ---
\usepackage{graphicx}
\usepackage{tikz}
\usetikzlibrary{arrows.meta, positioning, calc, shapes.misc, backgrounds}
\usepackage[font=footnotesize]{subfig}

% --- 3. 表格增强 (核心优化) ---
\usepackage{booktabs}    % 学术三线表
\usepackage{multirow}    % 跨行
\usepackage{tabularx}    % 自适应列宽
\usepackage{nicematrix}  % 高级表格矩阵
% --- 4. 样式与容器 ---
\usepackage[most]{tcolorbox}
\usepackage{enumitem}

% --- 5. 学术配色定义 (去重并统一) ---
% 基础色调
\definecolor{headerblue}{RGB}{45, 62, 80}   % 深色表头
\definecolor{tableheadcolor}{RGB}{210, 226, 242} % 浅蓝色表头
\definecolor{rowgray}{RGB}{245, 245, 245}        % 斑马纹浅灰
\definecolor{ourwork}{RGB}{235, 245, 235}        % 突出显示方案(淡绿)

% 性能指标色
\definecolor{poscolor}{rgb}{0.0, 0.45, 0.75} % 蓝色(提升)
\definecolor{negcolor}{rgb}{0.75, 0.0, 0.0}  % 红色(下降)

% --- 6. 自定义命令与环境 ---
\newcommand{\cmark}{\ding{51}} % 漂亮的勾
\newcommand{\xmark}{\ding{55}} % 漂亮的叉

\newtheorem{theorem}{Theorem}
\newtheorem{proposition}{Proposition}
\newtheorem{lemma}{Lemma}
\newtheorem{corollary}{Corollary}

\hyphenation{op-tical net-works semi-conduc-tor}
\pagestyle{plain}

\begin{document}

\date{}
\title{\Large \bf Efficient One-Way Private Set Union Secure Against Malicious Senders from Symmetric-Key Techniques}
\author{{\rm Anonymous Author(s)}}

\maketitle

\begin{abstract}
Private Set Union (PSU) is a cryptographic primitive that allows two parties to compute the union of their sets without revealing their intersection. In the standard one-way setting, securing the PSU against a malicious sender is notoriously challenging. Existing solutions rely heavily on expensive public-key operations to extract the sender's effective input and enforce consistency across protocol phases, resulting in substantial performance bottlenecks. In this paper, we present the first linear ($O(n)$) malicious-sender-secure PSU protocol for the standard one-way setting that relies exclusively on symmetric-key techniques, except for base Oblivious Transfers (OTs). Rather than using heavyweight proofs to enforce input consistency, we introduce a novel approach that couples the sender's state across protocol phases. Our construction combines the Oblivious Pseudo-Random Function (OPRF) with a new Enhanced Multi-Query Reverse Private Membership Test (EMQRPMT). By further integrating the Secret-Shared OPRF (SSOPRF) and Oblivious Key-Value Stores (OKVS), our design eliminates the need for cuckoo hashing while ensuring that an accepted cross-phase inconsistency either leaves the union unchanged or requires guessing a hidden PRF value. We further introduce indexed equality to bind every comparison to its transfer coordinate: the open-output mode uses indexed OPRF equality, while the secret-shared mode hashes the full indexed comparison values and authenticates only the short tag comparison. Extensive experiments show that our protocols consistently outperform prior state-of-the-art protocols across a wide range of network settings, achieving speedups of $4.9\times$--$8.8\times$ in the malicious-sender setting and $4.6\times$--$6.9\times$ in the semi-honest setting.
\end{abstract}

\section{Introduction}

In a Private Set Union (PSU) protocol, a sender and a receiver each hold a private set and jointly compute their union, while the elements in the intersection remain hidden from both parties. Most works consider the one-way PSU setting, in which only the receiver obtains the output. PSU has been used in a wide range of works to support privacy-preserving computation across various applications, such as cyber risk assessment~\cite{lv04,hlss16}, privacy-preserving data aggregation~\cite{bsm10}, and private identity matching~\cite{gmr21}.

Early PSU protocols~\cite{ks05,f07,hn12,dc17} relied heavily on expensive public-key techniques, resulting in high computational overhead. A major performance breakthrough did not emerge until Kolesnikov et al.~\cite{krtw19} proposed the first PSU protocol based on symmetric-key techniques. Therefore, designing PSU protocols based on symmetric-key techniques is highly beneficial for their practical efficiency. However, over the past several years, all PSU protocols based on symmetric-key techniques~\cite{gmr21,jsz22,jszg24,cssw25} have been developed only in the semi-honest model. The only works that consider malicious security~\cite{hn12,ghll22,pgt26} all rely on expensive public-key operations, such as zero-knowledge proofs and homomorphic encryption. This also indirectly reflects how challenging it is to achieve malicious security in PSU using only symmetric-key techniques, as no such protocol has emerged in more than a decade. Beyond the technical challenges, the ideal functionality of the PSU itself becomes rather subtle in the malicious setting. Since only the receiver obtains the union, a malicious receiver can trivially extract the sender's entire private set by inputting random dummy elements. This inherent feature of the ideal functionality makes security against a malicious receiver in the one-way setting theoretically of limited practical significance~\cite{hn12,ghll22,pgt26}. Therefore, in the one-way setting, malicious security for PSU is primarily concerned with a malicious sender. Moreover, we observe that even in the semi-honest setting, PSU protocols based on symmetric-key techniques~\cite{krtw19,gmr21,jsz22,jszg24,cssw25} do not achieve linear complexity. Therefore, a theoretically significant open question still remains in the study of PSU:
{\itshape Can one construct a PSU protocol in the standard one-way setting that achieves security against a malicious sender, relies solely on symmetric-key techniques apart from base Oblivious Transfers (OTs), and attains linear complexity?}

We answer the above question in the affirmative. Achieving malicious security hinges on input extraction in the ideal/real simulation paradigm. In the absence of zero-knowledge proofs, input extraction becomes highly challenging. Since a PSU protocol consists of multiple phases, a malicious sender can easily use inconsistent inputs across different phases of the execution. For example, it may use one set of elements in the early membership-testing phase, but later provide tampered messages or permute the input order in a subsequent phase. Such attacks, which violate cross-phase input consistency, prevent the simulator from accurately extracting the sender's effective input and thus cause the security proof to break down. Although many of the underlying submodules, such as Oblivious Pseudo-Random Function (OPRF) and OT, now admit maliciously secure instantiations, Pu et al.~\cite{pgt26} pointed out that these modules need to be bound together, and how to achieve such binding remains unknown. As a result, existing works have had to fall back on expensive public-key techniques to enforce protocol-state consistency.

In this paper, we replace proof-enforced consistency with protocol state that is intrinsically bound across phases. Our central component is a new Enhanced Multi-Query Reverse Private Membership Test (EMQRPMT). By combining Secret-Shared OPRF (SSOPRF)~\cite{bips18,aprr24,ybhk25,ylsd25,abbk26} with Oblivious Key-Value Stores (OKVS)~\cite{gprt21,rr22,bpsy23}, EMQRPMT eliminates the cuckoo hashing~\cite{cuckoo04} and alignment mechanisms used in prior works~\cite{gmr21,jsz22,jszg24,cssw25}. More importantly, the OPRF and SSOPRF outputs become coordinate-specific authentication values that connect membership testing to the later transfer. This yields a union-safe extraction rule: at a nonmember position, an accepted inconsistency requires predicting a hidden PRF value, while at a member position, an accepted substitution can recover only an item already in the receiver's set and therefore cannot change the union.

A second design step binds the equality test itself to this coordinate-wise state. A value-equality test alone does not identify which result controls which transfer slot. We incorporate a fresh session identifier, the batch length, and the global coordinate into every full 128-bit comparison input before deriving its equality tag. In the open-output mode this derivation uses a fresh malicious-receiver-secure RsOPRF; in the secret-shared mode both parties apply a domain-separated hash locally and one-sided authenticated GMW compares only the resulting $w$-bit tags. The effective equality tag fixed at coordinate $i$ is therefore tied to the $i$th OTE or EQOTE position, ruling out cross-coordinate reuse. A malicious sender may suppress a true match by changing its tag, but it cannot create a match at a nonmember coordinate without guessing a hidden value or tag. Together, EMQRPMT and indexed equality give a symmetric-key PSU protocol with $O(n)$ computation and communication.

In summary, our main contributions are as follows.

\textbf{Theoretical breakthrough}. We present the first malicious-sender-secure PSU protocol in the standard one-way setting that relies solely on symmetric-key techniques, except for base OTs. Moreover, our EMQRPMT protocol eliminates the reliance on cuckoo hashing~\cite{cuckoo04} in prior PSU protocols~\cite{gmr21,jsz22,jszg24,cssw25} based on symmetric-key techniques, which is a key step in enabling our PSU construction to achieve linear $O(n)$ computation and communication complexity. Our indexed equality protocols complete the state binding by tying every comparison tag to its global transfer coordinate. In addition, EMQRPMT naturally extends to other primitives (see Appendix~\ref{secpso}) and may be of independent interest.

\textbf{Model completeness}. In response to during-execution leakage~\cite{jszg24,pgt26}, we provide two protocol variants (Figures~\ref{malpsu} and~\ref{malpsu1}) while preserving the standard one-way functionality, including an enhanced variant that prevents such leakage via secret-shared state. We further present a semi-honest variant of our protocol in Figure~\ref{semipsu}.

\textbf{Excellent practical performance}. We implement our protocols and evaluate them extensively under a broad range of LAN and WAN settings. We further compare our one-way malicious-sender-secure protocol with the state-of-the-art one-way malicious-sender-secure construction~\cite{pgt26}, and our semi-honest variant with the state-of-the-art semi-honest protocols~\cite{jszg24,cssw25,tbz25}. Compared with~\cite{pgt26} (EUROCRYPT~2026), our protocol achieves speedups ranging from $4.9\times$ to $8.8\times$ in the malicious-sender setting. Compared with~\cite{tbz25} (USENIX Security~2025), it achieves speedups ranging from $4.6\times$ to $6.9\times$ in the semi-honest setting.

\section{Technical Overview}
\label{secoverview}

Our goal is to realize a linear-time malicious-sender-secure PSU protocol in the standard one-way setting using only symmetric-key techniques, except for base OTs. This section presents a high-level overview of our construction, the main challenges, and the core intuition behind our design.

We begin with the design of existing mainstream efficient semi-honest PSU protocols and then progressively generalize them to achieve security against the malicious sender. Prior works~\cite{krtw19,gmr21,jsz22,zcl23,czz24,jszg24,cssw25} generally follow the Multi-Query Reverse Private Membership Test (MQRPMT) paradigm for constructing PSU protocols. Let both parties hold sets of size $n$, where the sender holds $X = \{x_i\}_{i\in[n]}$ and the receiver holds $Y$. Concretely, by invoking an MQRPMT protocol, the receiver obtains a bit vector $E = \{e_i\}_{i\in[n]}$, where $e_i = 1$ indicates that $x_i \in Y$. The parties then invoke an OT Extension (OTE) protocol~\cite{iknp03,kos15,rrt23}, in which the sender provides $\{(x_i,\bot)\}_{i\in[n]}$ and the receiver provides $\{e_i\}_{i\in[n]}$ as inputs. Let $Z$ be the set consisting of all non-$\bot$ values obtained by the receiver. The receiver then outputs the union $U = Z \cup Y$.

A malicious sender may arbitrarily craft the OT messages, causing the receiver to obtain incorrect items rather than the intended elements in $X \setminus Y$. To handle such adversarial behavior, the simulator must extract the sender's effective input during the simulation. Without this extraction, the simulator cannot consistently program the ideal functionality $\mathcal{F}_{\mathsf{PSU}}$ to produce outputs that match the sender's real-world behavior.

\textbf{Challenge 1: How to ensure that the sender cannot forge OT messages}. To address this challenge, we examined prior malicious-sender-secure PSU protocols~\cite{hn12,ghll22,pgt26}, which rely on expensive zero-knowledge proofs. Since our goal is to use only symmetric-key operations, a different approach is needed. Fortunately, the malicious Private Set Intersection (PSI) protocol of Liu et al.~\cite{lzq23} provides useful inspiration. Their key idea is to introduce an OPRF protocol that enables the extraction of the parties' effective inputs. 

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=gray!60,
    arc=0mm,
    boxrule=0.5pt,
    left=10pt,
    right=10pt,
    top=8pt,
    bottom=8pt,
    sharp corners,
    width=0.95\linewidth,
    enhanced
]
\textbf{Input}: The sender $\mathcal{P}_1$ holds a private set $X$, and the receiver $\mathcal{P}_2$ holds a private set $Y$.\\
\textbf{Output}: The receiver $\mathcal{P}_2$ outputs the union $X \cup Y$.\\
\textbf{Common}: $\mathcal{F}_{\mathsf{OPRF}}$, $\mathcal{F}_{\mathsf{MQRPMT}}$, and $\mathcal{F}_{\mathsf{OTE}}$.
\begin{enumerate}[leftmargin=*, itemindent=0em,itemsep=0.0em]
    \item $\mathcal{P}_2$ acts as the OPRF sender with key $k^\mathsf{o} \in \{0,1\}^\kappa$, while $\mathcal{P}_1$ acts as the OPRF receiver with input set $X$. They invoke $\mathcal{F}_{\mathsf{OPRF}}$, after which $\mathcal{P}_1$ obtains
    $X^\prime=\{F^\mathsf{o}(k^\mathsf{o},x)\mid x\in X\}$.
    Meanwhile, $\mathcal{P}_2$ locally computes
    $Y^\prime=\{F^\mathsf{o}(k^\mathsf{o},y)\mid y\in Y\}$.

    \item Let $X^\prime=(x_1^\prime,\ldots,x_n^\prime)$. $\mathcal{P}_1$ and $\mathcal{P}_2$ invoke the ideal functionality $\mathcal{F}_{\mathsf{MQRPMT}}$ with inputs $X^\prime$ and $Y^\prime$, respectively. $\mathcal{P}_2$ obtains $E=\{e_i\}_{i\in[n]}$ such that, for each $i$, $e_i=1$ if and only if $x_i^\prime\in Y^\prime$.
    \label{blueprint2}
    \item $\mathcal{P}_1$ inputs $\{(x_i\|x_i^\prime,\bot)\}_{i\in[n]}$, while $\mathcal{P}_2$ inputs $E$, to invoke the ideal functionality $\mathcal{F}_{\mathsf{OTE}}$. $\mathcal{P}_2$ receives
    $Z = \{z_i\|z_i^\prime\}$ and computes
    $Z^*=\{z_i \mid F^\mathsf{o}(k^\mathsf{o},z_i)=z_i^\prime \}$.
       \label{blueprint3}

    \item $\mathcal{P}_2$ outputs the union
    $X \cup Y = Y \cup Z^*$.
\end{enumerate}
\end{tcolorbox}
\caption{A toy blueprint for a malicious-sender-secure PSU protocol}
\label{beginpsu}
\end{figure}

Figure~\ref{beginpsu} illustrates an initial high-level blueprint of our PSU protocol. At the outset of the protocol, PSU sender $\mathcal{P}_1$ acts as the OPRF receiver on its input set $X$, while PSU receiver $\mathcal{P}_2$ acts as the OPRF sender with key $k^\mathsf{o}$. Later, when forming the OT messages, $\mathcal{P}_1$ provides tuples of the form $(x_i\|x_i^\prime,\bot)$, where $x_i^\prime=F^\mathsf{o}(k^\mathsf{o},x_i)$. Since $\mathcal{P}_1$ does not know $k^\mathsf{o}$, the probability that it can produce a valid tag for an unqueried item is negligible. This rules out OT-message forgery. Therefore, Challenge~1 can be addressed by introducing only a single additional OPRF protocol. Moreover, driven by the rapid advances in PSI, maliciously secure OPRF protocols~\cite{rs21,rr22,bpsy23} have become remarkably efficient in recent years.

However, realizing a malicious-sender-secure PSU using only symmetric-key techniques turns out to be significantly more challenging than we initially anticipated. Preventing $\mathcal{P}_1$ from forging OTE messages alone is insufficient. It is also necessary to couple the input ordering used in Steps~\ref{blueprint2} and~\ref{blueprint3} of Figure~\ref{beginpsu}, namely, the inputs to MQRPMT and OTE. To illustrate this issue, consider the simple case where $X=\{x_1,x_2\}$. After executing the OPRF protocol, the sender obtains $x_1^\prime=F^\mathsf{o}(k^\mathsf{o},x_1)$ and $x_2^\prime=F^\mathsf{o}(k^\mathsf{o},x_2)$. It can then mount the following attack: it invokes MQRPMT on the ordered inputs $(x_1^\prime,x_2^\prime)$, but later invokes OTE using the reordered messages $((x_2\|x_2^\prime,\bot),(x_1\|x_1^\prime,\bot))$. To see this more concretely, focus on the first position. There are two cases:
\begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
  \item If $x_1 \in Y$, then $e_1 = 1$, and the receiver obtains $\bot$ at the first OTE position. Hence, $x_2$ is not output.
  \item If $x_1 \notin Y$, then $e_1 = 0$. Since $(x_2 \| x_2^\prime,\bot)$ is a valid OT input that has merely been reordered, the receiver instead obtains $x_2$. 
\end{itemize}

Therefore, in the real protocol, whether $x_2$ is output depends entirely on the value of $e_1$, which is determined by $x_1$. In other words, $x_2$ is output only if the receiver does not hold $x_1$. This behavior cannot be simulated in the ideal world. Once the simulator extracts an effective set $X_{\mathsf{eff}}$ and submits it to $\mathcal{F}_{\mathsf{PSU}}$, the functionality simply returns $X_{\mathsf{eff}} \cup Y$. If $x_2 \in X_{\mathsf{eff}}$, then $x_2$ is output regardless of whether $x_1 \in Y$. Thus, the real execution induces a conditional output behavior for $x_2$, whereas the ideal functionality can only realize unconditional output, creating an inherent inconsistency. We refer to this as a mix-and-match attack. Note that the mix-and-match attack is not specific to Fig.~\ref{beginpsu}. Rather, we observe that it is inherent to PSU protocols that follow the paradigm of first performing membership tests and then executing OT, since a malicious sender can permute the order of its items, thereby breaking the correspondence between the two stages.

\textbf{Challenge 2: How to prevent the mix-and-match attack}. We propose an Enhanced MQRPMT (EMQRPMT), whose ideal functionality $\mathcal{F}_{\mathsf{EMQRPMT}}$ is given in Figure~\ref{figrpmt}, to replace the original MQRPMT and couple the input ordering used by the membership test to the later OTE messages. Unlike the original MQRPMT, it not only outputs the bits $e_i$ indicating whether $x_i \in Y$\footnote{When presented as a standalone protocol, MQRPMT uses $X$ and $Y$ to denote the parties' inputs.}, but also produces additive shares of a PRF value on each input $x_i$, with the shares distributed to the two parties.

\begin{figure}[htb]
\centering
\begin{tikzpicture}[
    scale=0.86, every node/.style={transform shape},
    node distance=0.8cm and 5.2cm, % 保持合适的 5.2cm 间距
    party/.style={draw, thick, fill=white, double, double distance=1.2pt, minimum width=2.2cm, minimum height=0.7cm, font=\sffamily\small\bfseries},
    func/.style={draw, line width=0.8pt, fill=gray!8, chamfered rectangle, inner sep=4pt},
    msg/.style={-{Stealth[inset=0pt, length=5pt, width=4pt]}, line width=0.7pt},
    res/.style={-{Stealth[inset=0pt, length=5pt, width=4pt]}, line width=0.7pt, dashed},
    note/.style={font=\small, black, fill=white, inner sep=1.2pt, align=center},
    stepnum/.style={circle, fill=black, text=white, font=\scriptsize\bfseries, inner sep=1pt, draw=white, line width=1pt}
]

    % 1. 绘制参与方
    \node[party] (P1) {$\mathcal{P}_1: X$};
    \node[party, right=5.2cm of P1] (P2) {$\mathcal{P}_2: Y$};
    
    % --- Step 4: Final Recovery ---
    \node[draw, line width=0.8pt, fill=blue!3, below=7.0cm of $(P1)!0.5!(P2)$, text width=6.0cm, align=left, font=\small, inner sep=5pt] (out) {
        \textbf{Local Recovery} (\textit{by} $\mathcal{P}_2$):\\
        \vspace{2pt}
        \quad \textbullet~ Filter: $Z^* = \{z_i \mid (F^\mathsf{o}(k^\mathsf{o},z_i)=z_i^\prime)$\\
        \quad\quad\quad\quad $\text{and } (z_i^{\prime\prime}\oplus \langle F^\mathsf{sso}(k^\mathsf{sso},x^\prime_i)\rangle_2$\\
        \quad\quad\quad\quad $= F^\mathsf{sso}(k^\mathsf{sso},z_i^\prime))\}$\\
        \quad \textbullet~ \textbf{Output:} $Y \cup Z^*$
    };

    % 2. 绘制生命线
    \draw[line width=1.1pt, gray!35] (P1.south) -- +(0,-7.8);
    \draw[line width=1.1pt, gray!35] (P2.south) -- +(0,-7.8);

    % --- 阶段背景 ---
    \begin{scope}[on background layer]
        \fill[gray!6] ($(P1.south)+(0,-0.2)$) rectangle ($(P2.south)+(0,-2.0)$);
        \fill[gray!6] ($(P1.south)+(0,-4.3)$) rectangle ($(P2.south)+(0,-6.5)$);
    \end{scope}

    % --- Step 1: OPRF ---
    \node[func, below=0.7cm of $(P1)!0.5!(P2)$] (Foprf) {$\mathcal{F}_{\mathsf{OPRF}}$};
    \node[stepnum, anchor=center] at (Foprf.north west) {1}; 
    
    \draw[msg] ([yshift=-0.4cm]P1.south) -- (Foprf.west) node[pos=0.4, above, note] {$X$};
    \draw[msg] ([yshift=-0.4cm]P2.south) -- (Foprf.east) node[pos=0.4, above, note] {$k^\mathsf{o} \leftarrow \{0,1\}^\kappa$};
    \draw[res] (Foprf.west) -- ([yshift=-1.3cm]P1.south) node[pos=0.5, below, note] {$X' = \{F^\mathsf{o}(k^\mathsf{o}, x)\}$};
    \node[font=\footnotesize, blue!40!black, below=1.7cm of $(P1)!0.5!(P2)$] (Ynote) 
        {$\blacksquare$ \textit{$\mathcal{P}_2$ local computes:} $Y' = \{F^\mathsf{o}(k^\mathsf{o}, y) \mid y \in Y\}$};

    % --- Step 2: EMQRPMT (修改功能名称) ---
    \node[func, below=3.0cm of $(P1)!0.5!(P2)$] (Fmq) {$\mathcal{F}_{\mathsf{EMQRPMT}}$};
    \node[stepnum, anchor=center] at (Fmq.north west) {2}; 
    
    \draw[msg] ([yshift=-2.6cm]P1.south) -- (Fmq.west) node[pos=0.4, above, note] {$X'$};
    \draw[msg] ([yshift=-2.6cm]P2.south) -- (Fmq.east) node[pos=0.4, above, note] {$Y', k^\mathsf{sso} \leftarrow \{0,1\}^{4\kappa}$};
    
    % 修改返回结果：P1 去掉 <E>_1，P2 把 <E>_2 换成 E
    \draw[res] (Fmq.west) -- ([yshift=-3.8cm]P1.south) node[pos=0.45, below, note] {$\{\langle F^\mathsf{sso}(k^\mathsf{sso}, x'_i) \rangle_1\}$};
    \draw[res] (Fmq.east) -- ([yshift=-3.8cm]P2.south) node[pos=0.45, below, note] {$E,$\\$\{\langle F^\mathsf{sso}(k^\mathsf{sso}, x'_i) \rangle_2\}$};

    % --- Step 3: OTE (修改功能名称) ---
    \node[func, below=5.3cm of $(P1)!0.5!(P2)$] (Fote) {$\mathcal{F}_{\mathsf{OTE}}$};
    \node[stepnum, anchor=center] at (Fote.north west) {3}; 
    
    % 修改输入：P1 去掉 <E>_1，P2 将 <E>_2 换成 E
    \draw[msg] ([yshift=-4.8cm]P1.south) -- (Fote.west) node[pos=0.35, above, note] {$\{(x_i \| x_i^\prime \| \langle F^\mathsf{sso}(k^\mathsf{sso}, x^\prime_i) \rangle_1, \bot)\}$};
    \draw[msg] ([yshift=-4.8cm]P2.south) -- (Fote.east) node[pos=0.4, above, note] {$E$};
    
    \draw[res] (Fote.east) -- ([yshift=-6.2cm]P2.south) node[pos=0.45, below, note] {$Z = \{z_i\|z_i^\prime\|z_i^{\prime\prime} \}$};

    % --- Step 4 箭头连接 ---
    \draw[msg, darkgray, thin] ([yshift=-7.0cm]P2.south) -- (out.east);

\end{tikzpicture}
\caption{Overview of our PSU protocol secure against a malicious sender.}
\label{psuoverview}
\end{figure}

The PSU protocol flow is shown in Figure~\ref{psuoverview}. Specifically, $\mathcal{P}_2$ additionally samples a key $k^\mathsf{sso}$ and runs EMQRPMT with $\mathcal{P}_1$, which holds the ordered vector $X^\prime=(x_1^\prime,\ldots,x_n^\prime)$, where $x_i^\prime=F^\mathsf{o}(k^\mathsf{o},x_i)$. As a result, $\mathcal{P}_1$ obtains $\{\langle F^\mathsf{sso}(k^\mathsf{sso},x_i^\prime)\rangle_1\}_{i\in[n]}$, while $\mathcal{P}_2$ obtains the bit vector $E=(e_1,\ldots,e_n)$ together with $\{\langle F^\mathsf{sso}(k^\mathsf{sso},x_i^\prime)\rangle_2\}_{i\in[n]}$. Subsequently, sender $\mathcal{P}_1$ provides $\{(x_i\|x_i^\prime\|\langle F^\mathsf{sso}(k^\mathsf{sso},x_i^\prime)\rangle_1,\bot)\}_{i\in[n]}$ as its OTE messages, while $\mathcal{P}_2$ continues to use $E$ as its input to OTE. Receiver $\mathcal{P}_2$ obtains $Z=\{z_i\|z_i^\prime\|z_i^{\prime\prime}\}$ and computes $Z^*=\{z_i\mid F^\mathsf{o}(k^\mathsf{o},z_i)=z_i^\prime\text{ and }z_i^{\prime\prime}\oplus\langle F^\mathsf{sso}(k^\mathsf{sso},x_i^\prime)\rangle_2=F^\mathsf{sso}(k^\mathsf{sso},z_i^\prime)\}$. Finally, $\mathcal{P}_2$ outputs the union $Y\cup Z^*$.

We now explain why this is sufficient to rule out the mix-and-match attack. Consider again a sender that changes the tuple placed at the first OTE position. If the corresponding EMQRPMT query is a nonmember, the relevant PRF value is hidden from the sender. To make a reordered tuple pass the second verification equation, the sender must predict the PRF difference between the original query and the substituted tag, which succeeds only with the bounded guessing probability. Hence, except with negligible probability, every accepted tuple at a nonmember position is consistent with the query fixed at that position. The situation is different at a member position: values exposed through the OKVS may allow the sender to translate its share to another member tag. However, the OPRF check then guarantees that the recovered plaintext is an element of $Y$, so the substitution cannot change the union. Returning to the ideal world, the simulator includes the accepted nonmember tuples in the sender's effective input and may ignore substitutions among member tuples. The resulting set produces exactly the same union as the real execution. Appendix~\ref{proofpsusec} formalizes this union-safe consistency argument and uses it directly in the final simulation.

A highly subtle but critical issue is how the receiver should handle invalid OTE messages. At first glance, one may expect the receiver to abort whenever a consistency check fails. In our setting, however, this is not viable. A malicious sender can deliberately place a malformed tuple in the first OTE branch to test whether the corresponding item belongs to $Y$: if the item is absent, then $e_i=0$, the receiver retrieves the malformed tuple and aborts; if the item is present, then $e_i=1$, the receiver obtains $\bot$ and does not abort. Hence, observable abort behavior would itself leak membership information to the sender. Therefore, the receiver must ignore invalid OTE messages, even when it can detect that the sender is cheating. This introduces additional complexity into the simulation. The simulator uses only accepted elements as the sender's effective input, so the number of extracted elements may be smaller than $|X|$. Furthermore, the simulator cannot simply pad the extracted set to fix this mismatch, since it does not know $Y$. This is nevertheless permitted by $\mathcal{F}_{\mathsf{PSU}}$, which accepts a malicious sender input of size at most $n$, and follows the standard treatment in prior works~\cite{rs21,rr22,bpsy23,pgt26}.

Jia et al.~\cite{jszg24} require the MQRPMT output $E=\{e_i\}_{i\in[n]}$ to remain unavailable to the receiver until the final transfer, whereas Pu et al.~\cite{pgt26} treat this timing requirement as an additional concern in the semi-honest receiver setting. We support both interfaces. Figure~\ref{psuoverview} gives $E$ to $\mathcal{P}_2$ after EMQRPMT, while Figure~\ref{psuoverview1} retains $E$ as Boolean shares and feeds them directly to EQOTE, following~\cite{jszg24,tbz25}. In both cases, the equality result at coordinate $i$ must remain bound to the $i$th transfer slot. This requirement motivates the indexed equality design below.

\begin{figure}[htb]
\centering
\begin{tikzpicture}[
    scale=0.86, every node/.style={transform shape},
    node distance=0.8cm and 5.2cm, % 完美的中间值 5.2cm
    party/.style={draw, thick, fill=white, double, double distance=1.2pt, minimum width=2.2cm, minimum height=0.7cm, font=\sffamily\small\bfseries},
    func/.style={draw, line width=0.8pt, fill=gray!8, chamfered rectangle, inner sep=4pt},
    msg/.style={-{Stealth[inset=0pt, length=5pt, width=4pt]}, line width=0.7pt},
    res/.style={-{Stealth[inset=0pt, length=5pt, width=4pt]}, line width=0.7pt, dashed},
    note/.style={font=\small, black, fill=white, inner sep=1.2pt, align=center},
    stepnum/.style={circle, fill=black, text=white, font=\scriptsize\bfseries, inner sep=1pt, draw=white, line width=1pt}
]

    % 1. 绘制参与方
    \node[party] (P1) {$\mathcal{P}_1: X$};
    \node[party, right=5.2cm of P1] (P2) {$\mathcal{P}_2: Y$};
    
    % --- Step 4: Final Recovery ---
    % 缩小宽度到 5.6cm，减少无用的缩进，使整体更紧凑居中
    \node[draw, line width=0.8pt, fill=blue!3, below=7.0cm of $(P1)!0.5!(P2)$, text width=5.6cm, align=left, font=\small, inner sep=5pt] (out) {
        \textbf{Local Recovery} (\textit{by} $\mathcal{P}_2$):\\
        \vspace{2pt}
        \quad \textbullet~ Filter: $Z^* = \{z_i \mid (F^\mathsf{o}(k^\mathsf{o},z_i)=z_i^\prime)$\\
        \quad\quad\quad\quad $\text{and } (z_i^{\prime\prime}\oplus \langle F^\mathsf{sso}(k^\mathsf{sso},x^\prime_i)\rangle_2$\\
        \quad\quad\quad\quad $= F^\mathsf{sso}(k^\mathsf{sso},z_i^\prime))\}$\\
        \quad \textbullet~ \textbf{Output:} $Y \cup Z^*$
    };

    % 2. 绘制生命线 (整体随之上移变短)
    \draw[line width=1.1pt, gray!35] (P1.south) -- +(0,-7.8);
    \draw[line width=1.1pt, gray!35] (P2.south) -- +(0,-7.8);

    % --- 阶段背景 ---
    \begin{scope}[on background layer]
        \fill[gray!6] ($(P1.south)+(0,-0.2)$) rectangle ($(P2.south)+(0,-2.0)$);
        \fill[gray!6] ($(P1.south)+(0,-4.3)$) rectangle ($(P2.south)+(0,-6.5)$);
    \end{scope}

    % --- Step 1: OPRF ---
    \node[func, below=0.7cm of $(P1)!0.5!(P2)$] (Foprf) {$\mathcal{F}_{\mathsf{OPRF}}$};
    \node[stepnum, anchor=center] at (Foprf.north west) {1}; 
    
    \draw[msg] ([yshift=-0.4cm]P1.south) -- (Foprf.west) node[pos=0.4, above, note] {$X$};
    \draw[msg] ([yshift=-0.4cm]P2.south) -- (Foprf.east) node[pos=0.4, above, note] {$k^\mathsf{o} \leftarrow \{0,1\}^\kappa$};
    \draw[res] (Foprf.west) -- ([yshift=-1.3cm]P1.south) node[pos=0.5, below, note] {$X' = \{F^\mathsf{o}(k^\mathsf{o}, x)\}$};
    \node[font=\footnotesize, blue!40!black, below=1.7cm of $(P1)!0.5!(P2)$] (Ynote) 
        {$\blacksquare$ \textit{$\mathcal{P}_2$ local computes:} $Y' = \{F^\mathsf{o}(k^\mathsf{o}, y) \mid y \in Y\}$};

    % --- Step 2: ESSMQRPMT ---
    \node[func, below=3.0cm of $(P1)!0.5!(P2)$] (Fmq) {$\mathcal{F}_{\mathsf{ESSMQRPMT}}$};
    \node[stepnum, anchor=center] at (Fmq.north west) {2}; 
    
    \draw[msg] ([yshift=-2.6cm]P1.south) -- (Fmq.west) node[pos=0.4, above, note] {$X'$};
    \draw[msg] ([yshift=-2.6cm]P2.south) -- (Fmq.east) node[pos=0.4, above, note] {$Y', k^\mathsf{sso} \leftarrow \{0,1\}^{4\kappa}$};
    
    \draw[res] (Fmq.west) -- ([yshift=-3.7cm]P1.south) node[pos=0.45, below, note] {$\langle E \rangle_1,$\\$\{\langle F^\mathsf{sso}(k^\mathsf{sso}, x'_i) \rangle_1\}$};
    \draw[res] (Fmq.east) -- ([yshift=-3.7cm]P2.south) node[pos=0.45, below, note] {$\langle E \rangle_2,$\\$\{\langle F^\mathsf{sso}(k^\mathsf{sso}, x'_i) \rangle_2\}$};

    % --- Step 3: EQOTE ---
    \node[func, below=5.3cm of $(P1)!0.5!(P2)$] (Fote) {$\mathcal{F}_{\mathsf{EQOTE}}$};
    \node[stepnum, anchor=center] at (Fote.north west) {3}; 
    
    \draw[msg] ([yshift=-4.8cm]P1.south) -- (Fote.west) node[pos=0.35, above, note] {$\{(x_i \| x_i^\prime \| \langle F^\mathsf{sso}(k^\mathsf{sso}, x^\prime_i) \rangle_1, \bot)\},$\\$\langle E \rangle_1$};
    \draw[msg] ([yshift=-4.8cm]P2.south) -- (Fote.east) node[pos=0.4, above, note] {$\langle E \rangle_2$};
    
    \draw[res] (Fote.east) -- ([yshift=-6.2cm]P2.south) node[pos=0.45, below, note] {$Z = \{z_i\|z_i^\prime\|z_i^{\prime\prime} \}$};

    % --- Step 4 箭头连接 ---
    \draw[msg, darkgray, thin] ([yshift=-7.0cm]P2.south) -- (out.east);

\end{tikzpicture}
\caption{Overview of our PSU protocol secure against a malicious sender while preventing during-execution leakage.}
\label{psuoverview1}
\end{figure}

Figure~\ref{psuoverview1} replaces EMQRPMT with Enhanced Secret-Shared MQRPMT (ESSMQRPMT), whose ideal functionality $\mathcal{F}_{\mathsf{ESSMQRPMT}}$ is shown in Figure~\ref{figssmqrpmt}, and replaces OTE with equality OTE (EQOTE), whose ideal functionality $\mathcal{F}_{\mathsf{EQOTE}}$ is given in Figure~\ref{figeqote}. ESSMQRPMT returns Boolean shares of $\{e_i\}_{i\in[n]}$, and EQOTE consumes those shares directly, so neither party reconstructs $E$ before the final transfer. The output interface differs from EMQRPMT, but the coordinate binding and false-positive bound must be preserved.

At this point, the remaining challenge is to realize EMQRPMT and ESSMQRPMT. Existing MQRPMT protocols~\cite{krtw19,gmr21,jsz22,jszg24,cssw25,zcl23,czz24} cannot be inserted as black boxes. The required construction must simultaneously provide coordinate-aligned PRF shares for the final tuple check, fix the malicious sender's effective ordered queries before the OKVS is sent, bind each equality input to the corresponding transfer coordinate, and retain symmetric-key $O(n)$ overhead. Ordinary membership correctness implies none of these cross-phase properties, while the PSU proof needs all of them jointly.

\textbf{Challenge 3: How to construct a linear-time EMQRPMT and ESSMQRPMT based solely on symmetric-key operations for a malicious-sender-secure PSU}. The first obstacle is to obtain the PRF shares required by the final tuple check while fixing the ordered query behind every coordinate. SSOPRF~\cite{bips18,aprr24,ybhk25,ylsd25,abbk26} provides the right algebraic interface, but coordinate-wise share reconstruction alone does not determine when a malicious receiver's queries become fixed. Our composition requires each effective query to be fixed before $\mathcal{P}_2$ sends the OKVS and the two shares to reconstruct the PRF evaluation at that fixed query. We obtain this interface by retaining the APRR24 evaluator and adding two checks to its existing correlations. The first preprocesses a one-sided authenticated random-input correlation and opens an XOR correction to the receiver's query. The second binds the receiver's random ternary-OT choices to the preceding linear computation. Both checks use the one-sided authenticated-correlation and cut-and-choose techniques of ABHNS26~\cite{abbk26} and finish before the OKVS is sent.

The required corruption direction follows from the PSU output semantics. Changing a member bit from $1$ to $0$ can release only an item already in $Y$, leaving the union unchanged, whereas changing a nonmember bit from $0$ to $1$ can hide an item in $X\setminus Y$ and must remain negligible. We therefore protect against a malicious SSOPRF receiver $\mathcal{P}_1$, which is the malicious PSU sender and holds the ordered queries, while the SSOPRF sender $\mathcal{P}_2$ remains semi-honest. Fully malicious SSOPRF protocols~\cite{ybhk25,abbk26} protect an additional corruption direction that this composition does not use and increase the total cost by more than two orders of magnitude in our setting. Deriving the exact one-sided guarantee from the PSU semantics preserves the property needed by the final extraction without that additional cost.

The equality layer presents a second coordinate-binding problem. Its output $e_i$ selects the $i$th OTE branch, so the proof needs an effective comparison input tied to that exact coordinate. An ordinary batched OPRF evaluation binds an output to a value but not to its position in the PSU execution. A malicious OPRF receiver could otherwise move a valid response or tag between coordinates, recreating the mix-and-match problem after the ordered SSOPRF has already fixed its queries.

Our indexed open-output equality addresses this problem before the OPRF is evaluated. Each party binds its full comparison value to a fresh session identifier, the encoded batch length, and the global coordinate, and the parties then use these indexed values in a fresh OPRF invocation. The same global coordinate identifies the SSOPRF share, the OKVS decoding, the equality tag, and the final transfer slot. Consequently, the effective OPRF input extracted at coordinate $i$ cannot be reassigned to another slot without an input collision or a tag guess. Party $\mathcal{P}_1$ sends a fixed-length ordered tag vector, and $\mathcal{P}_2$ compares it with its locally derived tags. An incorrect tag sets $e_i=0$ rather than causing an abort, so a malicious $\mathcal{P}_1$ can suppress a true equality but cannot create a false one except with negligible probability. At a nonmember position, the comparison value held by $\mathcal{P}_2$ remains computationally indistinguishable from uniform given the preceding transcript, which yields the hidden-target bound.

For SSPEQT, an additional equality OPRF would be redundant because the tags must already enter authenticated GMW to obtain Boolean output shares. The parties instead hash their full 128-bit comparison values together with the same fresh session and global coordinate, then authenticated GMW following TinyOT~\cite{nnob12} compares only the resulting $w$-bit tags and returns Boolean shares. Appendix~\ref{secssoprf} proves the ordered-query and joint-reconstruction properties of SSOPRF, Appendix~\ref{secpeqt} gives both indexed equality modes, and Appendix~\ref{securitysecmq} proves the hidden-value bound.

\begin{figure}[htb]
\centering
\begin{tikzpicture}[
    scale=0.9, every node/.style={transform shape},
    node distance=0.8cm and 4.2cm, 
    % 实体样式
    party/.style={draw, thick, fill=white, double, double distance=1.2pt, minimum width=2.2cm, minimum height=0.7cm, font=\sffamily\small\bfseries},
    % 功能样式
    func/.style={draw, line width=0.8pt, fill=gray!8, chamfered rectangle, inner sep=4pt},
    % 箭头样式
    msg/.style={-{Stealth[inset=0pt, length=5pt, width=4pt]}, line width=0.7pt},
    res/.style={-{Stealth[inset=0pt, length=5pt, width=4pt]}, line width=0.7pt, dashed},
    % 标注背景 (允许换行)
    note/.style={font=\small, black, fill=white, inner sep=1.2pt, align=center},
    % 步骤编号
    stepnum/.style={circle, fill=black, text=white, font=\scriptsize\bfseries, inner sep=1pt, draw=white, line width=1pt}
]

    % 1. 绘制参与方
    \node[party] (P1) {$\mathcal{P}_1: X$};
    \node[party, right=4.2cm of P1] (P2) {$\mathcal{P}_2: Y$};
    
    % 2. 绘制生命线
    \draw[line width=1.1pt, gray!35] (P1.south) -- +(0,-7.4);
    \draw[line width=1.1pt, gray!35] (P2.south) -- +(0,-7.4);

    % --- 阶段背景 ---
    \begin{scope}[on background layer]
        \fill[gray!6] ($(P1.south)+(0,-0.2)$) rectangle ($(P2.south)+(0,-2.1)$);
        \fill[gray!6] ($(P1.south)+(0,-5.5)$) rectangle ($(P2.south)+(0,-6.9)$);
    \end{scope}

    % --- Step 1: SSOPRF ---
    \node[func] (Fss) at ([yshift=-0.8cm]$(P1)!0.5!(P2)$) {$\mathcal{F}_{\mathsf{SSOPRF}}$};
    \node[stepnum, anchor=center] at (Fss.north west) {1};
    
    \draw[msg] ([yshift=-0.4cm]P1.south) -- (Fss.west) node[pos=0.4, above, note] {$X$};
    \draw[msg] ([yshift=-0.4cm]P2.south) -- (Fss.east) node[pos=0.4, above, note] {$k^\mathsf{sso}$};
    
    \draw[res] (Fss.west) -- ([yshift=-1.2cm]P1.south) node[pos=0.45, below, note] {$\langle X^\prime \rangle_1 = \{\langle x_i^\prime \rangle_1\}$};
    \draw[res] (Fss.east) -- ([yshift=-1.2cm]P2.south) node[pos=0.45, below, note] {$\langle X^\prime \rangle_2 = \{\langle x_i^\prime \rangle_2\}$};
    
    % Y' 的本地计算说明 
    \node[font=\footnotesize, blue!40!black] (Ynote) at ([yshift=-1.8cm]$(P1)!0.5!(P2)$)
        {$\blacksquare$ \textit{$\mathcal{P}_2$ local computes:} $Y^\prime = \{F^\mathsf{sso}(k^\mathsf{sso}, y) \mid y \in Y\}$};
    
    % --- Step 2: OKVS Encode & Send ---
    % 【修改点】：Encode 在上，OKVS P 在下，符合先计算后发送的逻辑
    \draw[msg] ([yshift=-3.0cm]P2.south) -- ([yshift=-3.0cm]P1.south) 
        node[pos=0.5, above, note] {\textcolor{blue!50!black}{\textit{Encode:} $P \leftarrow \mathsf{Encode}(\{(y, F^{\mathsf{sso}}(k^\mathsf{sso},y)) \mid y \in Y\})$}\\[2pt]
        OKVS $P$};
    \node[stepnum] at ($(P2.south)+(-0.3,-3.0)$) {2}; 

    % --- Step 3-4: Local Prep ---
    \node[draw, thick, dashed, fill=blue!3, font=\small, text width=5.6cm, align=left, inner sep=6pt] 
        (local) at ([yshift=-4.6cm]$(P1)!0.5!(P2)$) {
        \textbf{Local Computation (Steps 3-4):} \\[4pt]
        $\bullet$ $\mathcal{P}_1$ decodes $t_i \leftarrow \mathsf{Decode}(P, x_i)$,\\
        \hspace*{1em} sets $q_{i,1} = \langle x_i^\prime \rangle_1 \oplus t_i$ \\[4pt]
        $\bullet$ $\mathcal{P}_2$ sets $q_{i,2} = \langle x_i^\prime \rangle_2$
    };

    % --- Step 5: PEQT ---
    \node[func] (Fpeqt) at ([yshift=-6.2cm]$(P1)!0.5!(P2)$) {$\mathcal{F}_{\mathsf{PEQT}}$};
    \node[stepnum, anchor=center] at (Fpeqt.north west) {5};
    
    \draw[msg] ([yshift=-5.8cm]P1.south) -- (Fpeqt.west) node[pos=0.4, above, note] {$q_{i,1}$};
    \draw[msg] ([yshift=-5.8cm]P2.south) -- (Fpeqt.east) node[pos=0.4, above, note] {$q_{i,2}$};
    \draw[res] (Fpeqt.east) -- ([yshift=-6.6cm]P2.south) node[pos=0.5, below, note] {$e_i$};

    % --- Final Output (Step 6) ---
    \node[draw, thick, fill=blue!3, text width=2.4cm, align=left, font=\small, inner sep=4pt] (out1) at ([yshift=-8.0cm]P1.south) {
        \textbf{Output at $\mathcal{P}_1$:}\\[2pt]
        $\langle X^\prime \rangle_1$
    };
    \draw[msg, darkgray, thin] ([yshift=-7.2cm]P1.south) -- (out1.north);

    \node[draw, thick, fill=blue!3, text width=2.4cm, align=left, font=\small, inner sep=4pt] (out2) at ([yshift=-8.0cm]P2.south) {
        \textbf{Output at $\mathcal{P}_2$:}\\[2pt]
        $E = \{e_i\}_{i\in[n]}$\\
        $\langle X^\prime \rangle_2$
    };
    \draw[msg, darkgray, thin] ([yshift=-7.2cm]P2.south) -- (out2.north);

\end{tikzpicture}
\caption{Overview of our EMQRPMT protocol.}
\label{mqrpmtoverview}
\end{figure}

Prior PSU protocols based on symmetric-key operations~\cite{jsz22,gmr21,jszg24,cssw25} typically combine cuckoo hashing~\cite{cuckoo04} with super-linear secret-shared permutations~\cite{cm13,cgp20}. Replacing only the permutation with the linear SSOPRF-based construction of Peceny et al.~\cite{prrs25} still leaves the cuckoo table and approximately $1.3n$ PEQT and OTE invocations. Our construction removes the bucket-alignment layer itself: SSOPRF preserves the sender's coordinates, while OKVS~\cite{gprt21,rr22,bpsy23} represents the receiver's key--value map. Exactly $n$ positions then enter the equality and transfer stages. The linear structure follows from this composition of SSOPRF and OKVS, rather than from substituting one primitive within the existing cuckoo-hashing layout.

Figure~\ref{mqrpmtoverview} illustrates the high-level execution flow of EMQRPMT. Within SSOPRF, PSU sender $\mathcal{P}_1$ acts as the receiver with its ordered input vector $X$, while PSU receiver $\mathcal{P}_2$ acts as the sender with a fresh key $k^\mathsf{sso}$. The parties obtain coordinate-aligned shares $\langle X^\prime\rangle_1$ and $\langle X^\prime\rangle_2$, with one effective query fixed at every coordinate before $\mathcal{P}_2$ sends the next message. Party $\mathcal{P}_2$ evaluates the PRF on $Y$, encodes the resulting key--value pairs into an OKVS $P$, and sends $P$ to $\mathcal{P}_1$. For each coordinate, $\mathcal{P}_1$ decodes $t_i$ and sets $q_{i,1}=\langle x_i^\prime\rangle_1\oplus t_i$, while $\mathcal{P}_2$ sets $q_{i,2}=\langle x_i^\prime\rangle_2$. Before the open-output OPRF evaluation, each $q_{i,j}$ is bound to the fresh equality session, the batch length, and the global index $i$. If $x_i\in Y$, OKVS correctness gives $q_{i,1}=q_{i,2}$, the indexed OPRF tags match, and $\mathcal{P}_2$ sets $e_i=1$. If $x_i\notin Y$, the value compared with $\mathcal{P}_1$'s fixed input remains hidden, and Proposition~\ref{hidden-target} bounds the probability of a false positive. Party $\mathcal{P}_2$ obtains $E$, while both parties retain their SSOPRF shares for the subsequent OTE consistency check.

ESSMQRPMT preserves this indexed binding without invoking the equality OPRF. Each party locally hashes its full $q_{i,j}$ together with a fresh equality session, the batch length, and $i$; authenticated GMW compares only the resulting $w$-bit tags and returns Boolean shares of $E$, which EQOTE consumes directly. The global coordinate now follows the sender's state through SSOPRF, OKVS decoding, equality, and the final transfer. Together, these choices turn EMQRPMT into the state-binding layer needed by PSU and close the mix-and-match gap without public-key consistency proofs.

\section{Recent Work}

\begin{table*}[htbp]
\centering
\caption{Comparison of complexity and security features of PSU protocols.}
\label{theoretical-comparison}
\resizebox{\textwidth}{!}{
\begin{NiceTabular}{l ccccc}[
  code-before = {
    \rowcolor{headerblue}{1}
    \rowcolors{2}{white}{rowgray}
    \rowcolor{ourwork}{12}
  }
]
\toprule
\textcolor{white}{\textbf{Protocols}} & \textcolor{white}{\textbf{Communication}} & \textcolor{white}{\textbf{Computation}} & \textcolor{white}{\textbf{Preventing During-Execution Leakage}} & \textcolor{white}{\textbf{Malicious Sender}} & \textcolor{white}{\textbf{Without Public-Key Operations}} \\
\midrule

KRTW19 \cite{krtw19}  & $O(n \log n)$ & $O(n \log n \log \log n)$ & \xmark & \xmark & \cmark \\
GMR$^+$21 \cite{gmr21} & $O(n \log n)$ & $O(n \log n)$             & \xmark & \xmark & \cmark \\
JSZ$^+$22 \cite{jsz22} & $O(n \log n)$ & $O(n \log n)$             & \xmark & \xmark & \cmark \\
GHLL22 \cite{ghll22} & $O(n)$ & $O(n \log \log n)$              & \xmark & \cmark & \xmark \\
ZCL$^+$23 \cite{zcl23} & $O(n)$        & $O(n)$                    & \xmark & \xmark & \xmark \\
CZZ$^+$24 \cite{czz24} & $O(n)$        & $O(n)$                    & \xmark & \xmark & \xmark \\
JSZG24 \cite{jszg24}   & $O(n \log n)$ & $O(n \log n)$             & \cmark & \xmark & \cmark \\
CSSW25 \cite{cssw25}   & $O(n \log n)$ & $O(n \log n)$             & \xmark & \xmark & \cmark \\
TBZ$^+$25 \cite{tbz25} & $O(n)$        & $O(n)$                    & \cmark & \xmark & \xmark \\
PGT26 \cite{pgt26}     & $O(n)$        & $O(n)$                    & \cmark & \cmark & \xmark \\
\midrule
\textbf{Ours} & $\mathbf{O(n)}$ & $\mathbf{O(n)}$ & \cmark & \cmark & \cmark \\
\bottomrule
\end{NiceTabular}
}
\end{table*}

We now briefly review existing PSU protocols, most of which are designed for the semi-honest setting. To the best of our knowledge, only \cite{hn12,ghll22,pgt26} consider the malicious setting. Table~\ref{theoretical-comparison} provides a theoretical comparison between several representative PSU protocols and our work.

Early PSU protocols were typically constructed from homomorphic encryption~\cite{ks05,f07,hn12,dc17}. Since they require evaluating encrypted polynomials on each input element, they incur substantial computational overhead and are therefore mainly of theoretical interest. In particular, Hazay and Nissim \cite{hn12} observed that malicious security for PSU can be achieved if the sender directly reveals its items to the receiver in the clear. This observation highlights an inherent feature of maliciously secure PSU: the receiver is overly powerful, in the sense that it can effectively extract the sender's items by submitting random inputs to the ideal functionality. In addition, Blanton and Aguiar~\cite{ba12} proposed a PSU protocol based on generic MPC, focusing on circuit construction while relying on general-purpose MPC for circuit evaluation, which results in considerable inefficiency.

A major breakthrough came in 2019, when Kolesnikov et al.~\cite{krtw19} proposed the first PSU protocol based on symmetric-key operations. The design principles introduced in this work have profoundly influenced the development of subsequent PSU protocols. Building on these ideas, Garimella et al.~\cite{gmr21} and Jia et al.~\cite{jsz22} proposed PSU protocols based on oblivious shuffling~\cite{cm13,cgp20}, achieving approximately a twofold performance improvement over~\cite{krtw19}. Jia et al.~\cite{jsz22} also pointed out that~\cite{hn12} is insecure due to a flaw in its bucketing technique: after bucketing, the receiver can distinguish between buckets that contain items from the set difference and those that do not. Building on this line of work, Gordon et al.~\cite{ghll22} proposed two PSU protocols, one in the semi-honest setting and the other secure against a malicious sender. However, their protocols rely on homomorphic encryption and incorporate expensive techniques, such as public-key commitment protocols and zero-knowledge proofs, making them highly inefficient in practice.

Zhang et al.~\cite{zcl23} later proposed the PSU protocol with linear complexity, giving two constructions: one based on symmetric-key encryption and generic MPC, and the other based on re-randomizable public-key encryption. Chen et al.~\cite{czz24} subsequently proposed a simple and efficient PSU protocol under the DDH assumption, which also achieves linear complexity and offers better practical performance than~\cite{zcl23}. Jia et al.~\cite{jszg24} further observed that the standard PSU functionality may leak the intersection size to the receiver. Such leakage can be fatal if the receiver aborts the protocol prematurely, and was termed ``during-execution leakage.'' In response to this issue, Chandran et al.~\cite{cssw25} proposed an efficient PSU protocol that can be instantiated using any circuit PSI protocol based on cuckoo hashing or simple hashing. In their approach, the circuit PSI protocol is executed over the PRF values of the original input sets, enabling the sender and the receiver to obtain shares of the intersection indicator bits. More recently, for the balanced setting, Tu et al.~\cite{tbz25} proposed a PSU protocol in the setting of \cite{jszg24} that prevents during-execution leakage and incurs lower computational costs than \cite{jszg24,zcl23}.

Very recently, Pu et al.~\cite{pgt26} proposed a PSU protocol secure against a malicious sender, as well as a maliciously secure PSU protocol with two-sided output. They pointed out that the ``during-execution leakage'' introduced by Jia et al.~\cite{jszg24} is unnecessary in the semi-honest setting. Moreover, they showed that, in the standard one-way PSU setting, the strong power of a malicious receiver makes full malicious security, in particular meaningful security against a malicious receiver, difficult to formulate and achieve. However, their malicious-sender-secure protocol for the standard one-way output setting still relies on a large number of public-key operations and therefore remains inefficient. Our work, by contrast, presents an efficient PSU protocol for the standard one-way setting that achieves security against a malicious sender using only symmetric-key operations, except for base OTs.

\section{Preliminaries}

\subsection{Notations}

We consider two parties: a sender $\mathcal{P}_1$ with input set $X \subset \{0,1\}^{\ell}$ and a receiver $\mathcal{P}_2$ with input set $Y \subset \{0,1\}^{\ell}$, where $\ell$ is the bit-length of each item. For simplicity, we assume $|X| = |Y| = n$. Let $\epsilon$ denote the redundancy rate of the OKVS, so its encoding length is $m = \epsilon n$. For a positive integer $n$, let $[n]=\{1,\ldots,n\}$. We use $\lambda$ and $\kappa$ to denote the statistical and computational security parameters, respectively, and $w$ for the equality-tag length. We write $a \| b$ for the concatenation of bit strings $a$ and $b$. Finally, $\langle \cdot \rangle_1$ and $\langle \cdot \rangle_2$ denote the secret shares held by $\mathcal{P}_1$ and $\mathcal{P}_2$, respectively, so that for any value $v$, $\langle v \rangle_1 \oplus \langle v \rangle_2 = v$.

\subsection{PSU}

PSU is an MPC protocol that allows two parties to jointly compute the union of their private sets without revealing their intersection. In our setting, the receiver $\mathcal{P}_2$ obtains the union while the sender $\mathcal{P}_1$ learns nothing. We consider static corruption and stand-alone sequential composition. Security against a malicious sender is with abort, as captured by $\mathcal{F}_{\mathsf{PSU}}$ in Figure~\ref{psu_functionality}.

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=black,
    arc=0mm,
    boxrule=0.5pt,
    left=6pt,           % 缩减左内边距
    right=6pt,          % 缩减右内边距
    top=4pt,            % 缩减上内边距
    bottom=4pt,         % 缩减下内边距
    sharp corners,
    width=\linewidth,
    enhanced
]
    \noindent \textsc{Parameters}: Input sizes $n$, item length $\ell$, and two parties: sender $\mathcal{P}_1$ and receiver $\mathcal{P}_2$.

    \noindent \textsc{Functionality}:
    \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
        \item Wait for a set $X \subset \{0, 1\}^\ell$ from party $\mathcal{P}_1$.
        \item Wait for a set $Y \subset \{0, 1\}^\ell$ from party $\mathcal{P}_2$.
        \item If an input is malformed, $|X|>n$, or $|Y|\neq n$, send $\perp$ to $\mathcal{P}_2$ and halt.
        \item Before the output is delivered, a corrupted $\mathcal{P}_1$ may abort. In this case, send $\perp$ to $\mathcal{P}_2$ and halt.
        \item Send $X \cup Y$ to party $\mathcal{P}_2$ and halt.
    \end{itemize}
\end{tcolorbox}
\caption{Ideal functionality $\mathcal{F}_\mathsf{PSU}$ for PSU.}
\label{psu_functionality}
\end{figure}

\subsection{OPRF}

OPRF~\cite{cm20,rr22} enables its receiver to learn the evaluation of a PRF on a private input under its sender's key, while hiding the input from the OPRF sender and the key from the OPRF receiver. Its ideal functionality $\mathcal{F}_{\mathsf{OPRF}}$ is given in Fig.~\ref{figoprf}. We also use secret-shared OPRF (SSOPRF)~\cite{bips18,aprr24,ybhk25,ylsd25,abbk26}, whose functionality $\mathcal{F}_{\mathsf{SSOPRF}}$ in Fig.~\ref{figssoprf} outputs additive shares of the PRF value. In our composition, malicious PSU sender $\mathcal{P}_1$ is the SSOPRF receiver (query holder), while PSU receiver $\mathcal{P}_2$ is the SSOPRF sender (key holder). The outer OPRF uses $F^\mathsf{o}$, while SSOPRF uses $F^\mathsf{sso}$. Batched calls take ordered vectors and return coordinate-aligned vectors. Each SSOPRF coordinate uses fresh sharing randomness, including coordinates that contain the same input.

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=black,
    arc=0mm,
    boxrule=0.5pt,
    left=6pt,
    right=6pt,
    top=4pt,
    bottom=4pt,
    sharp corners,
    width=\linewidth,
    enhanced
]
    \noindent \textsc{Parameters}: A PRF $F:\{0,1\}^{\kappa}\times\{0,1\}^{L}\rightarrow\{0,1\}^{\mathsf{out}}$, security parameter $\kappa$, and input size $n$.

    \noindent \textsc{Functionality}:
    \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
        \item Wait for a key $k \in \{0,1\}^\kappa$ from $\mathcal{P}_2$.
        \item Wait for an ordered vector $X=(x_1,\ldots,x_n)\in(\{0,1\}^{L})^n$ from $\mathcal{P}_1$.
        \item Send the coordinate-aligned vector $(F(k,x_1),\ldots,F(k,x_n))$ to $\mathcal{P}_1$ and halt.
    \end{itemize}
\end{tcolorbox}
\caption{Ideal functionality $\mathcal{F}_{\mathsf{OPRF}}$ for OPRF.}
\label{figoprf}
\end{figure}

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=black,
    arc=0mm,
    boxrule=0.5pt,
    left=6pt,
    right=6pt,
    top=4pt,
    bottom=4pt,
    sharp corners,
    width=\linewidth,
    enhanced
]
    \noindent \textsc{Parameters}: Output length $\mathsf{out2}$, security parameter $\kappa$, and input size $n$.

    \noindent \textsc{Functionality}:
    \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
        \item Wait for a key $k^\mathsf{sso} \in \{0,1\}^{4\kappa}$ from $\mathcal{P}_2$.
        \item Wait for an ordered vector $X=(x_1,\ldots,x_n)\in(\{0,1\}^*)^n$ from $\mathcal{P}_1$.
        \item Independently sample $s_{1,i}\leftarrow\{0,1\}^{\mathsf{out2}}$ and set $s_{2,i}=F^\mathsf{sso}(k^\mathsf{sso},x_i)\oplus s_{1,i}$ for every $i\in[n]$.
        \item Send $(s_{1,1},\ldots,s_{1,n})$ to $\mathcal{P}_1$ and $(s_{2,1},\ldots,s_{2,n})$ to $\mathcal{P}_2$, then halt.
    \end{itemize}
\end{tcolorbox}
\caption{Ideal functionality $\mathcal{F}_{\mathsf{SSOPRF}}$ for SSOPRF.}
\label{figssoprf}
\end{figure}

\subsection{OKVS}

We recall the OKVS~\cite{gprt21,rr22,bpsy23}, a data structure that encodes $n$ key-value pairs while hiding the input keys, provided that the values are pseudorandom. Let $\mathcal{K}$ and $\mathcal{V}$ denote the key and value domains, respectively. An OKVS consists of the following two algorithms:
\begin{itemize}[leftmargin=*, itemindent=0em, itemsep=0.0em]
  \item $\mathsf{Encode}(\{(k_i, v_i)\}_{i\in[n]})$: A randomized algorithm that outputs either an encoding $P \in \mathcal{V}^m$, where $m = \epsilon n$, or $\perp$.

  \item $\mathsf{Decode}(P, k)$: A deterministic algorithm that takes an encoding $P$ and a key $k \in \mathcal{K}$, and outputs a value $v \in \mathcal{V}$.
\end{itemize}

A secure OKVS should satisfy the following properties:

\textbf{Correctness with negligible failure}. The encoding fails with probability at most $2^{-\lambda}$. If $P \neq \perp$, then $\mathsf{Decode}(P, k_i) = v_i$ for all $i \in [n]$.

\textbf{Obliviousness}. No probabilistic polynomial-time adversary can distinguish between encodings of the same uniformly random values under two different sets of distinct keys.

\textbf{Randomness of non-input decodings}. If the input values $\{v_i\}_{i\in[n]}$ are uniformly random, then for any $k \notin \{k_1,\dots,k_n\}$, the output $\mathsf{Decode}(P, k)$ is computationally indistinguishable from a uniformly random value in $\mathcal{V}$.


\subsection{PEQT}

PEQT allows two parties to compare private inputs without disclosing the inputs themselves. The functionality $\mathcal{F}_{\mathsf{PEQT}}$ in Figure~\ref{figpeqt} gives the equality vector only to $\mathcal{P}_2$, while allowing a malicious $\mathcal{P}_1$ to suppress matches. Its secret-shared variant, SSPEQT, distributes the equality vector as Boolean shares, as specified by $\mathcal{F}_{\mathsf{SSPEQT}}$ in Figure~\ref{figsspeqt}. Appendix~\ref{secpeqt} instantiates PEQT with indexed OPRF equality and SSPEQT with full-value indexed hashing followed by a secret-shared tag comparison.

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=black,
    arc=0mm,
    boxrule=0.5pt,
    left=6pt,
    right=6pt,
    top=4pt,
    bottom=4pt,
    sharp corners,
    width=\linewidth,
    enhanced
]
    \noindent \textsc{Parameters}: Number of instances $n$, item length $\ell$, and two parties: $\mathcal{P}_1$ and $\mathcal{P}_2$.

    \noindent \textsc{Functionality}:
    \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
        \item Wait for a vector $X = (x_1, \dots, x_n) \in (\{0, 1\}^\ell)^n$ from $\mathcal{P}_1$ and $Y = (y_1, \dots, y_n) \in (\{0, 1\}^\ell)^n$ from $\mathcal{P}_2$.
        \item If an input is malformed, send $\perp$ to $\mathcal{P}_2$ and halt.
        \item Compute a vector $E = (e_1, \dots, e_n) \in \{0, 1\}^n$, where $e_i = 1$ if $x_i = y_i$ and $e_i = 0$ otherwise.
        \item If $\mathcal{P}_1$ is corrupted, it may independently mark coordinates for suppression without receiving $E$. Set every marked coordinate to $0$. It may instead abort, in which case send $\perp$ to $\mathcal{P}_2$ and halt.
        \item Send $E$ to $\mathcal{P}_2$ and halt.
    \end{itemize}
\end{tcolorbox}
\caption{Ideal functionality $\mathcal{F}_{\mathsf{PEQT}}$ for PEQT.}
\label{figpeqt}
\end{figure}

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=black,
    arc=0mm,
    boxrule=0.5pt,
    left=6pt,
    right=6pt,
    top=4pt,
    bottom=4pt,
    sharp corners,
    width=\linewidth,
    enhanced
]
    \noindent \textsc{Parameters}: Number of instances $n$, item length $\ell$, and two parties: $\mathcal{P}_1$ and $\mathcal{P}_2$.

    \noindent \textsc{Functionality}:
    \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
        \item Wait for a vector $X = (x_1, \dots, x_n) \in (\{0, 1\}^\ell)^n$ from $\mathcal{P}_1$ and $Y = (y_1, \dots, y_n) \in (\{0, 1\}^\ell)^n$ from $\mathcal{P}_2$.
        \item If an input is malformed, send $\perp$ to $\mathcal{P}_2$ and halt.
        \item Compute a vector $E = (e_1, \dots, e_n) \in \{0, 1\}^n$, where $e_i = 1$ if $x_i = y_i$ and $e_i = 0$ otherwise.
        \item If $\mathcal{P}_1$ is corrupted, it may independently mark coordinates for suppression without receiving $E$. Set every marked coordinate to $0$. It may instead abort, in which case send $\perp$ to $\mathcal{P}_2$ and halt.
        \item Sample $\langle E\rangle_1\leftarrow\{0,1\}^n$ uniformly and set $\langle E\rangle_2=E\oplus\langle E\rangle_1$.
        \item Send $\langle E \rangle_1$ to $\mathcal{P}_1$ and $\langle E \rangle_2$ to $\mathcal{P}_2$, then halt.
    \end{itemize}
\end{tcolorbox}
\caption{Ideal functionality $\mathcal{F}_{\mathsf{SSPEQT}}$ for SSPEQT.}
\label{figsspeqt}
\end{figure}

\section{Our PSU Protocol}

This section presents our suite of efficient linear PSU protocols. We first introduce EMQRPMT, a core primitive that augments membership testing with PRF-based input bindings. Building on EMQRPMT, we construct our malicious-sender-secure PSU protocol, and further provide two extensions: a secret-shared variant that eliminates during-execution leakage, and a streamlined variant for the semi-honest setting.

\subsection{Our Enhanced MQRPMT Construction}

The primary objective of our EMQRPMT is to enable the receiver to identify elements in the intersection while simultaneously generating PRF-based bindings that enforce the consistency needed by the subsequent OT phase. The ideal functionality $\mathcal{F}_{\mathsf{EMQRPMT}}$ is formally defined in Figure~\ref{figrpmt}, and its secret-shared variant $\mathcal{F}_{\mathsf{ESSMQRPMT}}$ is shown in Figure~\ref{figssmqrpmt}.

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=black,
    arc=0mm,
    boxrule=0.5pt,
    left=6pt,
    right=6pt,
    top=4pt,
    bottom=4pt,
    sharp corners,
    width=\linewidth,
    enhanced
]
    \noindent \textsc{Parameters}: Input sizes $n$, item length $\ell$, PRF output length $\mathsf{out2}$, security parameter $\kappa$, and two parties: sender $\mathcal{P}_1$ and receiver $\mathcal{P}_2$.

    \noindent \textsc{Functionality}:
    \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
        \item Wait for a vector $X = (x_1, \cdots, x_{n}) \in (\{0, 1\}^\ell)^{n}$ from the sender $\mathcal{P}_1$.
        \item Wait for a set $Y \subset \{0, 1\}^\ell$ and a key $k^\mathsf{sso}\in\{0,1\}^{4\kappa}$ from the receiver $\mathcal{P}_2$.
        \item Compute a vector $E = (e_1, \dots, e_{n}) \in \{0, 1\}^{n}$, where $e_i = 1$ if $x_i \in Y$ and $e_i = 0$ otherwise.
        \item Independently sample $s_{1,i}\leftarrow\{0,1\}^{\mathsf{out2}}$ and set $s_{2,i}=F^\mathsf{sso}(k^\mathsf{sso},x_i)\oplus s_{1,i}$ for every $i\in[n]$. Send $(s_{1,1},\ldots,s_{1,n})$ to $\mathcal{P}_1$.
        \item If $\mathcal{P}_1$ is corrupted, it may independently mark coordinates for suppression without receiving $E$. Set every marked coordinate to $0$. It may instead abort, in which case send $\perp$ to $\mathcal{P}_2$ and halt.
        \item Send $E$ and $(s_{2,1},\ldots,s_{2,n})$ to $\mathcal{P}_2$, then halt.
    \end{itemize}
\end{tcolorbox}
\caption{Ideal functionality $\mathcal{F}_{\mathsf{EMQRPMT}}$ for EMQRPMT.}
\label{figrpmt}
\end{figure}


\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=black,
    arc=0mm,
    boxrule=0.5pt,
    left=6pt,
    right=6pt,
    top=4pt,
    bottom=4pt,
    sharp corners,
    width=\linewidth,
    enhanced
]
    \noindent \textsc{Parameters}: Input sizes $n$, item length $\ell$, PRF output length $\mathsf{out2}$, security parameter $\kappa$, and two parties: sender $\mathcal{P}_1$ and receiver $\mathcal{P}_2$.

    \noindent \textsc{Functionality}:
    \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
        \item Wait for a vector $X = (x_1, \cdots, x_n) \in (\{0,1\}^\ell)^n$ from the sender $\mathcal{P}_1$.
        \item Wait for a set $Y \subset \{0,1\}^\ell$ and a key $k^\mathsf{sso}\in\{0,1\}^{4\kappa}$ from the receiver $\mathcal{P}_2$.
        \item Compute a vector $E = (e_1, \dots, e_n) \in \{0,1\}^n$, where $e_i = 1$ if $x_i \in Y$ and $e_i = 0$ otherwise.
        \item Independently sample $s_{1,i}\leftarrow\{0,1\}^{\mathsf{out2}}$ and set $s_{2,i}=F^\mathsf{sso}(k^\mathsf{sso},x_i)\oplus s_{1,i}$ for every $i\in[n]$. Sample $\langle E\rangle_1\leftarrow\{0,1\}^n$ and send it together with $(s_{1,1},\ldots,s_{1,n})$ to $\mathcal{P}_1$.
        \item If $\mathcal{P}_1$ is corrupted, it may independently mark coordinates for suppression without receiving $E$. Set every marked coordinate to $0$. It may instead abort, in which case send $\perp$ to $\mathcal{P}_2$ and halt.
        \item Set $\langle E\rangle_2=E\oplus\langle E\rangle_1$.
        \item Send $\langle E \rangle_2$ and $(s_{2,1},\ldots,s_{2,n})$ to $\mathcal{P}_2$, then halt.
    \end{itemize}
\end{tcolorbox}
\caption{Ideal functionality $\mathcal{F}_{\mathsf{ESSMQRPMT}}$ for ESSMQRPMT.}
\label{figssmqrpmt}
\end{figure}

Our linear EMQRPMT construction, detailed in Figure~\ref{mqrpmt}, leverages the efficiency of OKVS and SSOPRF to achieve strict $\mathcal{O}(n)$ complexity while avoiding hashing-bucket alignment, such as cuckoo hashing~\cite{cuckoo04}. The execution proceeds as follows. First, within $\mathcal{F}_{\mathsf{SSOPRF}}$, $\mathcal{P}_1$ acts as the SSOPRF receiver with the ordered input vector $X$, while $\mathcal{P}_2$ acts as the SSOPRF sender with key $k^\mathsf{sso}$. This functionality provides $\mathcal{P}_1$ and $\mathcal{P}_2$ with coordinate-aligned shares $\langle X^\prime\rangle_1$ and $\langle X^\prime\rangle_2$ of the PRF evaluations for $\mathcal{P}_1$'s queries, while $\mathcal{P}_2$ concurrently evaluates the exact PRF values for its own set $Y$. For the concrete realization, the effective query at every coordinate is fixed before the next message, and the two shares at that coordinate jointly reconstruct the PRF evaluation of the fixed query. Next, $\mathcal{P}_2$ constructs an OKVS $P$ by encoding $\{(y,F^\mathsf{sso}(k^\mathsf{sso},y))\mid y\in Y\}$ and transmits $P$ to $\mathcal{P}_1$. Upon receiving $P$, $\mathcal{P}_1$ locally decodes it for each $x_i$ to obtain a payload $t_i$, which it masks with its SSOPRF share to compute $q_{i,1}=\langle F^\mathsf{sso}(k^\mathsf{sso},x_i)\rangle_1\oplus t_i$. Simultaneously, $\mathcal{P}_2$ sets $q_{i,2}=\langle F^\mathsf{sso}(k^\mathsf{sso},x_i)\rangle_2$. Finally, the parties invoke $\mathcal{F}_{\mathsf{PEQT}}$ using $q_{i,1}$ and $q_{i,2}$. If $x_i\in Y$, OKVS correctness gives $q_{i,1}=q_{i,2}$ and hence $e_i=1$. If the fixed query is a nonmember, the value compared against the malicious party's input remains hidden, so equality occurs only with the error probability analyzed in Appendix~\ref{securitysecmq}.

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,           % 背景色
    colframe=gray!60,        % 边框颜色
    arc=0mm,                 % 直角
    boxrule=0.5pt,           % 边框粗细
    left=6pt,                % 左边距
    right=6pt,               % 右边距
    top=4pt,                 % 上边距
    bottom=4pt,              % 下边距
    sharp corners,           % 强制直角
    width=\linewidth,        % 盒宽度
    enhanced                 % 启用高级渲染
]
\textbf{Input}: The sender $\mathcal{P}_1$ holds a private set $X$, and the receiver $\mathcal{P}_2$ holds a private set $Y$.\\
\textbf{Output}: $\mathcal{P}_1$ outputs $\langle X^\prime\rangle_1=\{\langle F^{\mathsf{sso}}(k^\mathsf{sso},x)\rangle_1\mid x\in X\}$. $\mathcal{P}_2$ outputs a vector $E=(e_1,\ldots,e_n)\in\{0,1\}^{n}$ such that for each $i$, $e_i=1$ if and only if $x_i\in Y$, and $\langle X^\prime\rangle_2=\{\langle F^{\mathsf{sso}}(k^\mathsf{sso},x)\rangle_2\mid x\in X\}$.\\
\textbf{Common}: An OKVS construction $(\mathsf{Encode},\mathsf{Decode})$, $F^\mathsf{sso}: \{0,1\}^{4\kappa} \times \{0,1\}^\ell \rightarrow \{0,1\}^{\mathsf{out2}}$, and the ideal functionalities $\mathcal{F}_{\mathsf{SSOPRF}}$, $\mathcal{F}_{\mathsf{PEQT}}$.
\begin{enumerate}[leftmargin=*, itemindent=0em,itemsep=0.0em]
\item Let $X=(x_1,\ldots,x_n)$. Party $\mathcal{P}_1$ acts as the SSOPRF receiver with ordered queries $X$, and $\mathcal{P}_2$ acts as the SSOPRF sender with key $k^\mathsf{sso}\in\{0,1\}^{4\kappa}$. They invoke $\mathcal{F}_{\mathsf{SSOPRF}}$ and obtain the coordinate-aligned shares $\langle X^\prime\rangle_1=\{\langle F^{\mathsf{sso}}(k^\mathsf{sso},x_i)\rangle_1\}_{i\in[n]}$ and $\langle X^\prime\rangle_2=\{\langle F^{\mathsf{sso}}(k^\mathsf{sso},x_i)\rangle_2\}_{i\in[n]}$, respectively. Party $\mathcal{P}_2$ also computes $Y^\prime=\{F^{\mathsf{sso}}(k^\mathsf{sso},y)\mid y\in Y\}$ locally.
\item $\mathcal{P}_2$ encodes $P \leftarrow \mathsf{Encode}(\{(y, F^{\mathsf{sso}}(k^\mathsf{sso},y))\mid y\in Y\})$, then sends $P$ to $\mathcal{P}_1$.
\item $\mathcal{P}_1$ decodes $t_i \leftarrow \mathsf{Decode}(P,x_i)$ for all $x_i \in X$.
\item $\mathcal{P}_1$ sets $q_{i,1}=\langle F^{\mathsf{sso}}(k^\mathsf{sso},x_i)\rangle_1 \oplus t_i$, and $\mathcal{P}_2$ sets $q_{i,2}=\langle F^{\mathsf{sso}}(k^\mathsf{sso},x_i)\rangle_2$.
\label{stepmqrpmt}
\item For each $i\in[n]$, $\mathcal{P}_1$ inputs $q_{i,1}$ and $\mathcal{P}_2$ inputs $q_{i,2}$ to invoke the ideal functionality $\mathcal{F}_{\mathsf{PEQT}}$. $\mathcal{P}_2$ receives outputs $e_i$.
\item $\mathcal{P}_1$ outputs $\langle X^\prime\rangle_1$, and $\mathcal{P}_2$ outputs $E = \{e_i\}_{i\in[n]}$ and $\langle X^\prime\rangle_2$.
\end{enumerate}
\end{tcolorbox}
\caption{Our linear EMQRPMT protocol.}
\label{mqrpmt}
\end{figure}

\textbf{Correctness}. We demonstrate that for any honest execution, the intersection indicator $e_i = 1$ if and only if $x_i \in Y$.
\textbf{Case 1: $x_i \in Y$}. According to the correctness property of OKVS, the decoded payload $t_i$ will exactly match the encoded value $F^{\mathsf{sso}}(k^{\mathsf{sso}}, x_i)$. By the definition of the SSOPRF, we have $\langle F^{\mathsf{sso}}(k^{\mathsf{sso}}, x_i) \rangle_1 \oplus \langle F^{\mathsf{sso}}(k^{\mathsf{sso}}, x_i) \rangle_2 = F^{\mathsf{sso}}(k^{\mathsf{sso}}, x_i)$. Substituting $t_i$ into $\mathcal{P}_1$'s equation yields: $q_{i,1} = \langle F^{\mathsf{sso}}(k^{\mathsf{sso}}, x_i) \rangle_1 \oplus F^{\mathsf{sso}}(k^{\mathsf{sso}}, x_i) = \langle F^{\mathsf{sso}}(k^{\mathsf{sso}}, x_i) \rangle_2 = q_{i,2}.$ Consequently, $\mathcal{F}_{\mathsf{PEQT}}$ evaluates to equality, yielding $e_i = 1$.

\textbf{Case 2: $x_i \notin Y$}. By the obliviousness and randomness properties of OKVS for non-input keys, the decoded value $t_i$ is indistinguishable from a uniformly random string. Therefore, $q_{i,1}$ equals $q_{i,2}$ with probability $\mathcal{O}(2^{-\mathsf{out2}})$, while the OPRF-based PEQT has false-positive probability at most $2^{-w}$. Otherwise, $e_i=0$.
These secret shares $\langle X^\prime \rangle_1$ and $\langle X^\prime \rangle_2$ are intentionally preserved to serve as cryptographic binding MACs in the subsequent PSU construction.

Appendix~\ref{app:ssmqrpmt} gives the ESSMQRPMT, the secret-shared variant used to prevent during-execution leakage.

\subsection{Our PSU Construction}

We next show how to build PSU protocols from the EMQRPMT paradigm.

\textbf{Malicious-sender-secure PSU}. The primary challenge in securing PSU against a malicious sender in the standard one-way setting is preventing the mix-and-match attack, in which an adversary uses inconsistent inputs across different protocol phases. Our construction, shown in Figure~\ref{malpsu}, resolves this issue by leveraging the PRF-based authentication shares generated during the EMQRPMT phase.

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,           % 背景色
    colframe=gray!60,        % 边框颜色
    arc=0mm,                 % 直角边框
    boxrule=0.5pt,           % 边框粗细
    left=6pt,                % 左边距
    right=6pt,               % 右边距
    top=4pt,                 % 上边距
    bottom=4pt,              % 下边距
    sharp corners,           % 强制直角
    width=\linewidth         % 盒宽度
]
\textbf{Input}: The sender $\mathcal{P}_1$ holds a private set $X$, and the receiver $\mathcal{P}_2$ holds a private set $Y$.\\
\textbf{Output}: The receiver $\mathcal{P}_2$ outputs the union $X \cup Y$.\\
\textbf{Common}: $F^\mathsf{o}: \{0,1\}^\kappa \times \{0,1\}^{\ell} \rightarrow \{0,1\}^{\mathsf{out1}}$, $F^\mathsf{sso}: \{0,1\}^{4\kappa} \times \{0,1\}^{\mathsf{out1}} \rightarrow \{0,1\}^{\mathsf{out2}}$, and the ideal functionalities $\mathcal{F}_{\mathsf{OPRF}}$, $\mathcal{F}_{\mathsf{SSOPRF}}$, $\mathcal{F}_{\mathsf{PEQT}}$, and $\mathcal{F}_{\mathsf{OTE}}$.

\begin{enumerate}[leftmargin=*, itemindent=0em,itemsep=0.0em]
    \item $\mathcal{P}_1$ uniformly permutes its indexed input vector and uses this order throughout the protocol.
    \item Let $X=(x_1,\ldots,x_n)$. Party $\mathcal{P}_2$ acts as the OPRF sender with key $k^\mathsf{o}$, and $\mathcal{P}_1$ acts as the OPRF receiver with ordered input $X$. They invoke $\mathcal{F}_{\mathsf{OPRF}}$. Party $\mathcal{P}_1$ obtains $X^\prime=(F^\mathsf{o}(k^\mathsf{o},x_1),\ldots,F^\mathsf{o}(k^\mathsf{o},x_n))$, while $\mathcal{P}_2$ locally computes $Y^\prime=\{F^\mathsf{o}(k^\mathsf{o},y)\mid y\in Y\}$.

    \item Party $\mathcal{P}_2$ samples $k^{\mathsf{sso}} \leftarrow \{0,1\}^{4\kappa}$. The parties run the EMQRPMT protocol in Figure~\ref{mqrpmt} on $X^\prime$ and $(Y^\prime,k^\mathsf{sso})$. Party $\mathcal{P}_1$ receives $\{\langle F^{\mathsf{sso}}(k^\mathsf{sso},x^\prime_i)\rangle_1\}_{i\in[n]}$. Party $\mathcal{P}_2$ receives $E=(e_1,\ldots,e_n)$ and $\{\langle F^\mathsf{sso}(k^\mathsf{sso},x^\prime_i)\rangle_2\}_{i\in[n]}$.
    
    \item Let $X=(x_1,\ldots,x_n)$. $\mathcal{P}_1$ inputs the set $\{(x_i \| x_i^\prime \| \langle F^{\mathsf{sso}}(k^\mathsf{sso}, x^\prime_i) \rangle_1,\bot)\}_{i\in[n]}$, while $\mathcal{P}_2$ inputs $E$ to invoke the ideal functionality $\mathcal{F}_{\mathsf{OTE}}$. $\mathcal{P}_2$ receives $Z=(z_1\| z_1^\prime \| z_1^{\prime\prime},\ldots,z_n\| z_n^\prime\| z_n^{\prime\prime})$ and computes $Z^* = \{ z_i \mid (F^{\mathsf{o}}(k^\mathsf{o}, z_i) = z_i') \text{ and } (z_i'' \oplus \langle F^\mathsf{sso}(k^{\mathsf{sso}}, x_i') \rangle_2 = F^{\mathsf{sso}}(k^{\mathsf{sso}}, z_i')) \}$.

    \item $\mathcal{P}_2$ outputs the union $X \cup Y = Y \cup Z^*$.
\end{enumerate}
\end{tcolorbox}
\caption{Our PSU against a malicious sender.}
\label{malpsu}
\end{figure}

The execution proceeds as follows. First, in the initial blinding phase, the parties invoke $\mathcal{F}_{\mathsf{OPRF}}$, where $\mathcal{P}_1$ obtains an ordered vector of pseudorandom tags $X^\prime$ corresponding to its input $X$, while $\mathcal{P}_2$ locally computes $Y^\prime$ using $k^\mathsf{o}$. This maps the raw items into a blinded domain, preventing $\mathcal{P}_1$ from forging valid tags or prematurely learning set differences. Next, for membership testing and cross-phase consistency, the parties run EMQRPMT on $X^\prime$ and $Y^\prime$. As a result, $\mathcal{P}_2$ obtains the intersection bit vector $E$, while both parties simultaneously receive additive shares, denoted by $\langle F^\mathsf{sso}\rangle_1$ and $\langle F^\mathsf{sso}\rangle_2$, for the corresponding ordered queries. Finally, in the consistency-verified transfer phase, $\mathcal{P}_1$ acts as the OT sender and packs its original item $x_i$, the OPRF tag $x_i^\prime$, and its SSOPRF share into the message $m_{i,0}$. Party $\mathcal{P}_2$ uses $E$ as its choice bits to obtain the elements corresponding to $e_i=0$, namely, the set-difference elements. During local recovery, $\mathcal{P}_2$ applies a dual verification: it checks that the OPRF tag matches the recovered plaintext element and that the received SSOPRF share, when XORed with its local share at the same coordinate, matches the expected PRF evaluation at the received tag. At a nonmember coordinate, this enforces consistency with the query fixed by EMQRPMT except with negligible probability. At a member coordinate, an accepted substitution can recover only an item already contained in $Y$, and therefore cannot change the union.

\textbf{Correctness}. For any element $x_i \in X$:
\textbf{Case 1: $x_i \in X \setminus Y$}. The EMQRPMT yields $e_i = 0$, and thus $\mathcal{P}_2$ retrieves $m_{i,0} = (x_i \| x'_i \| \langle F^\mathsf{sso}(k^\mathsf{sso}, x'_i) \rangle_1)$ via $\mathcal{F}_{\mathsf{OTE}}$. The OPRF consistency check holds, and the MAC shares reconstruct to $F^\mathsf{sso}(k^\mathsf{sso}, x'_i)$. Therefore, $x_i$ is correctly included in $Z^*$.

\textbf{Case 2: $x_i \in X \cap Y$}. The EMQRPMT yields $e_i = 1$, so $\mathcal{P}_2$ retrieves $\bot$ and performs no recovery for this index. Since $x_i$ is already contained in $Y$, the final output $Y \cup Z^*$ still correctly represents the union.

\textbf{Preventing during-execution leakage}. As discussed in Section~\ref{secoverview}, to prevent during-execution leakage, we provide a strengthened variant of our protocol in Figure~\ref{malpsu1}. The protocol is accordingly transformed into a fully secret-shared form. Specifically, standard EMQRPMT and OTE are replaced with their secret-shared counterparts, ESSMQRPMT and EQOTE, so that the intersection indicator vector $E$ is represented as random Boolean shares $(\langle E\rangle_1,\langle E\rangle_2)$ held by the two parties. Because the final transfer depends only on the XOR of these shares, $\mathcal{P}_2$ learns nothing but random bits before the final transfer phase. This prevents during-execution leakage.

\begin{figure}[!t]
\centering
\begin{tcolorbox}[
    colback=white,           % 背景色
    colframe=gray!60,        % 边框颜色
    arc=0mm,                 % 直角
    boxrule=0.5pt,           % 边框粗细
    left=6pt,                % 左边距
    right=6pt,               % 右边距
    top=4pt,                 % 上边距
    bottom=4pt,              % 下边距
    sharp corners,           % 强制直角
    width=\linewidth,        % 盒宽度
    enhanced                 % 启用高级渲染
]
\textbf{Input}: The sender $\mathcal{P}_1$ holds a private set $X$, and the receiver $\mathcal{P}_2$ holds a private set $Y$.\\
\textbf{Output}: The receiver $\mathcal{P}_2$ outputs the union $X \cup Y$.\\
\textbf{Common}: $F^\mathsf{o}: \{0,1\}^\kappa \times \{0,1\}^{\ell} \rightarrow \{0,1\}^{\mathsf{out1}}$, $F^\mathsf{sso}: \{0,1\}^{4\kappa} \times \{0,1\}^{\mathsf{out1}} \rightarrow \{0,1\}^{\mathsf{out2}}$, and the ideal functionalities $\mathcal{F}_{\mathsf{OPRF}}$, $\mathcal{F}_{\mathsf{SSOPRF}}$, $\mathcal{F}_{\mathsf{SSPEQT}}$, and $\mathcal{F}_{\mathsf{EQOTE}}$.

\begin{enumerate}[leftmargin=*, itemindent=0em,itemsep=0.0em]
    \item $\mathcal{P}_1$ uniformly permutes its indexed input vector and uses this order throughout the protocol.
    \item Let $X=(x_1,\ldots,x_n)$. Party $\mathcal{P}_2$ acts as the OPRF sender with key $k^\mathsf{o}\in\{0,1\}^\kappa$, and $\mathcal{P}_1$ acts as the OPRF receiver with ordered input $X$. They invoke $\mathcal{F}_{\mathsf{OPRF}}$. Party $\mathcal{P}_1$ obtains $X^\prime=(F^\mathsf{o}(k^\mathsf{o},x_1),\ldots,F^\mathsf{o}(k^\mathsf{o},x_n))$, while $\mathcal{P}_2$ locally computes $Y^\prime=\{F^\mathsf{o}(k^\mathsf{o},y)\mid y\in Y\}$.

    \item Party $\mathcal{P}_2$ samples $k^{\mathsf{sso}} \leftarrow \{0,1\}^{4\kappa}$. The parties run the ESSMQRPMT protocol in Figure~\ref{ssmqrpmt} on $X^\prime$ and $(Y^\prime,k^\mathsf{sso})$. They receive $\langle E\rangle_1$ and $\langle E\rangle_2$ and their coordinate-aligned SSOPRF shares.
    
    \item Let $X=(x_1,\ldots,x_n)$. $\mathcal{P}_1$ inputs the set $\{(x_i \| x_i^\prime \| \langle F^\mathsf{sso}(k^\mathsf{sso},x^\prime_i)\rangle_1,\bot)\}_{i\in[n]}$ and $\langle E\rangle_1$, while $\mathcal{P}_2$ inputs $\langle E\rangle_2$ to invoke $\mathcal{F}_{\mathsf{EQOTE}}$. $\mathcal{P}_2$ receives $Z=(z_1\| z_1^\prime \| z_1^{\prime\prime},\ldots,z_n\| z_n^\prime \| z_n^{\prime\prime})$ and computes
    $Z^*=\{z_i \mid F^\mathsf{o}(k^\mathsf{o},z_i)=z_i^\prime \text{ and } z_i^{\prime\prime}\oplus \langle F^\mathsf{sso}(k^\mathsf{sso},x^\prime_i)\rangle_2 = F^\mathsf{sso}(k^\mathsf{sso},z_i^\prime)\}$.

    \item $\mathcal{P}_2$ outputs the union $X \cup Y = Y \cup Z^*$.
\end{enumerate}
\end{tcolorbox}
\caption{Our PSU against a malicious sender while preventing during-execution leakage.}
\label{malpsu1}
\end{figure}

\textbf{PRF output length setting}. To ensure collision resistance, security against forgery by a malicious sender, and consistency in the simulation proof, we characterize the output lengths $\mathsf{out1}$ and $\mathsf{out2}$ of $F^\mathsf{o}$ and $F^\mathsf{sso}$. A conservative count of all OPRF queries and candidate plaintexts gives $\mathsf{out1} \ge 2\log_2(4n) + \lambda$, while $\kappa \le \mathsf{out2} \le 256$. Appendix~\ref{lengthset} gives the complete analysis.

\textbf{Semi-honest variant}. Appendix~\ref{semi-honest-construction} gives the streamlined semi-honest construction in Figure~\ref{semipsu}. It removes the initial OPRF blinding and the downstream reuse of SSOPRF shares while retaining secret-shared membership bits. Its security proof appears in Appendix~\ref{proofpsusec}.


\section{Experiments}

We evaluate our malicious-sender-secure and semi-honest PSU protocols against recent protocols~\cite{jszg24,cssw25,tbz25,pgt26} under several network conditions. The evaluation addresses three questions:

\textbf{Q1}: Do our malicious-sender-secure protocols outperform PGT26~\cite{pgt26}? 

\textbf{Q2}: Does our semi-honest protocol outperform existing semi-honest protocols~\cite{jszg24,cssw25,tbz25}? 

\textbf{Q3}: Do these gains persist across different network settings?

\begin{figure}[!t]
  \centering

  % ---- Row 1: RTT ----
  \subfloat[RTT (Malicious-sender)\label{rtt1}]{%
    \includegraphics[width=0.46\columnwidth]{fig/rtt1.png}%
  }\hfill
  \subfloat[RTT (Semi-honest)\label{rtt2}]{%
    \includegraphics[width=0.46\columnwidth]{fig/rtt2.png}%
  }\\

  % ---- Row 2: Bandwidth ----
  \subfloat[Bandwidth (Malicious-sender)\label{bd1}]{%
    \includegraphics[width=0.46\columnwidth]{fig/bd1.png}%
  }\hfill
  \subfloat[Bandwidth (Semi-honest)\label{bd2}]{%
    \includegraphics[width=0.46\columnwidth]{fig/bd2.png}%
  }\\

  % ---- Row 3: Loss ----
  \subfloat[Loss (Malicious-sender)\label{loss1}]{%
    \includegraphics[width=0.46\columnwidth]{fig/loss1.png}%
  }\hfill
  \subfloat[Loss (Semi-honest)\label{loss2}]{%
    \includegraphics[width=0.46\columnwidth]{fig/loss2.png}%
  }

  \caption{Performance comparison of the protocols under different RTT, bandwidth, and packet loss settings for input size $2^{20}$ in the malicious-sender and semi-honest settings, respectively.}
  \label{figres}
\end{figure}

We implemented the protocols in C++; the code is available at \url{https://anonymous.4open.science/r/onemalpsu-80F5}. Experiments ran on a laptop with Ubuntu 20.04, 16 GB of RAM, and an 11th Gen Intel(R) Core(TM) i7-1165G7 CPU at 2.80 GHz. Each party used one CPU core. We set $\kappa=128$, $\lambda=40$, $w=64$, and both $\mathsf{out1}$ and $\mathsf{out2}$ to $128$ bits. The outer OPRF and open-output PEQT are instantiated with malicious-receiver-secure RsOPRF~\cite{rs21}. SSPEQT applies BLAKE3 to the full indexed 128-bit values and uses one-sided authenticated GMW only for the resulting $w$-bit equality tags. The SSOPRF implementation uses the APRR24~\cite{aprr24} evaluator augmented with the one-sided authenticated-correlation and cut-and-choose checks of ABHNS26~\cite{abbk26}; see Appendix~\ref{secssoprf} for the full construction. The OTE implementation follows RRT23~\cite{rrt23} and supports both security settings. We report results with the RR22~\cite{rr22} and BPSY23~\cite{bpsy23} OKVS constructions to separate the effect of this design choice. Network conditions are emulated with \texttt{tc}. Appendix~\ref{evamqrpmt} reports the EMQRPMT and ESSMQRPMT results. We do not compare with Piske and Trieu~\cite{pt26}, which studies the two-sided PSU setting rather than the one-sided setting considered here. We also do not compare with the concurrent work of Hao et al.~\cite{hao26}, because its full paper and implementation were not public when this work was completed.

\begin{table*}[!t]
\centering
\caption{Performance comparison under different network settings (Normalized to PGT26 \cite{pgt26}). Values in \textbf{\color{poscolor}blue} indicate speedup, while \color{negcolor}red \normalcolor values indicate increased overhead. $^*$ and $^\dagger$ denote OKVS instantiated with RR22 \cite{rr22} and BPSY23 \cite{bpsy23}. The RTT is fixed at $20$ ms and the packet loss rate is set to zero.}
\label{full-performance}
%%\renewcommand{\arraystretch}{1.2}

\resizebox{\textwidth}{!}{
\begin{NiceTabular}{ll cc cc cc cc}[
  code-before = {
    \rowcolor{headerblue}{1,2}          % 前两行（表头）深色背景
    \rowcolors{3}{white}{rowgray}        % 从第3行开始交替斑马纹
  }
]
\toprule
% 使用 \Block{2-1} 让 Size 和 Protocol 垂直跨两行居中
\Block{2-1}{\textcolor{white}{\textbf{Input Size ($n$)}}} & \Block{2-1}{\textcolor{white}{\textbf{Protocols}}} & \Block{1-2}{\textcolor{white}{\textbf{LAN}}} & & \Block{1-2}{\textcolor{white}{\textbf{WAN (200 Mbps)}}} & & \Block{1-2}{\textcolor{white}{\textbf{WAN (100 Mbps)}}} & & \Block{1-2}{\textcolor{white}{\textbf{Communication}}} & \\
\cmidrule(lr){3-4} \cmidrule(lr){5-6} \cmidrule(lr){7-8} \cmidrule(lr){9-10}

% 第二行对应的 Size 和 Protocol 位置留空即可
& & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Com (MB)}} & \textcolor{white}{\textbf{Ratio}} \\
\midrule

% --- 2^12 组 ---
\Block{5-1}{$2^{12}$} 
& PGT26 \cite{pgt26} & 0.60 & 1.00$\times$ & 1.00 & 1.00$\times$ & 1.03 & 1.00$\times$ & 1.14 & 1.00$\times$ \\
& Ours$^{*}$ (Fig. \ref{malpsu})        & 0.12 & \textbf{\color{poscolor}5.14$\times$} & 1.36 & \color{negcolor}0.73$\times$ & 1.38 & \color{negcolor}0.74$\times$ & 2.58 & \color{negcolor}0.44$\times$ \\
& Ours$^{*}$ (Fig. \ref{malpsu1})   & 0.11 & \textbf{\color{poscolor}5.47$\times$} & 1.33 & \color{negcolor}0.75$\times$ & 1.40 & \color{negcolor}0.74$\times$ & 2.58 & \color{negcolor}0.44$\times$ \\
& Ours$^\dagger$ (Fig. \ref{malpsu})   & 0.12 & \textbf{\color{poscolor}5.05$\times$} & 1.34 & \color{negcolor}0.74$\times$ & 1.44 & \color{negcolor}0.71$\times$ & 2.53 & \color{negcolor}0.45$\times$ \\
& Ours$^\dagger$ (Fig. \ref{malpsu1})  & 0.12 & \textbf{\color{poscolor}4.93$\times$} & 1.38 & \color{negcolor}0.72$\times$ & 1.44 & \color{negcolor}0.72$\times$ & 2.53 & \color{negcolor}0.45$\times$ \\
\midrule

% --- 2^14 组 ---
\Block{5-1}{$2^{14}$} 
& PGT26 \cite{pgt26} & 2.34 & 1.00$\times$ & 2.91 & 1.00$\times$ & 3.09 & 1.00$\times$ & 4.52 & 1.00$\times$ \\
& Ours$^{*}$ (Fig. \ref{malpsu})        & 0.37 & \textbf{\color{poscolor}6.26$\times$} & 1.94 & \textbf{\color{poscolor}1.50$\times$} & 2.19 & \textbf{\color{poscolor}1.41$\times$} & 7.95 & \color{negcolor}0.57$\times$ \\
& Ours$^{*}$ (Fig. \ref{malpsu1})   & 0.37 & \textbf{\color{poscolor}6.28$\times$} & 1.85 & \textbf{\color{poscolor}1.58$\times$} & 2.14 & \textbf{\color{poscolor}1.45$\times$} & 7.95 & \color{negcolor}0.57$\times$ \\
& Ours$^\dagger$ (Fig. \ref{malpsu})    & 0.37 & \textbf{\color{poscolor}6.31$\times$} & 1.86 & \textbf{\color{poscolor}1.57$\times$} & 2.14 & \textbf{\color{poscolor}1.45$\times$} & 7.84 & \color{negcolor}0.58$\times$ \\
& Ours$^\dagger$ (Fig. \ref{malpsu1})  & 0.38 & \textbf{\color{poscolor}6.23$\times$} & 1.84 & \textbf{\color{poscolor}1.58$\times$} & 2.12 & \textbf{\color{poscolor}1.46$\times$} & 7.84 & \color{negcolor}0.58$\times$ \\
\midrule

% --- 2^16 组 ---
\Block{5-1}{$2^{16}$} 
& PGT26 \cite{pgt26} & 9.26 & 1.00$\times$ & 10.28 & 1.00$\times$ & 10.97 & 1.00$\times$ & 18.01 & 1.00$\times$ \\
& Ours$^{*}$ (Fig. \ref{malpsu})        & 1.85 & \textbf{\color{poscolor}5.00$\times$} & 4.06 & \textbf{\color{poscolor}2.53$\times$} & 5.11 & \textbf{\color{poscolor}2.15$\times$} & 29.38 & \color{negcolor}0.61$\times$ \\
& Ours$^{*}$ (Fig. \ref{malpsu1})   & 1.57 & \textbf{\color{poscolor}5.91$\times$} & 4.05 & \textbf{\color{poscolor}2.54$\times$} & 5.09 & \textbf{\color{poscolor}2.16$\times$} & 29.37 & \color{negcolor}0.61$\times$ \\
& Ours$^\dagger$ (Fig. \ref{malpsu})    & 1.57 & \textbf{\color{poscolor}5.92$\times$} & 4.05 & \textbf{\color{poscolor}2.54$\times$} & 5.08 & \textbf{\color{poscolor}2.16$\times$} & 29.07 & \color{negcolor}0.62$\times$ \\
& Ours$^\dagger$ (Fig. \ref{malpsu1})  & 1.59 & \textbf{\color{poscolor}5.83$\times$} & 3.98 & \textbf{\color{poscolor}2.58$\times$} & 5.11 & \textbf{\color{poscolor}2.15$\times$} & 29.06 & \color{negcolor}0.62$\times$ \\
\midrule

% --- 2^18 组 ---
\Block{5-1}{$2^{18}$} 
& PGT26 \cite{pgt26} & 37.73 & 1.00$\times$ & 40.13 & 1.00$\times$ & 43.45 & 1.00$\times$ & 72.02 & 1.00$\times$ \\
& Ours$^{*}$ (Fig. \ref{malpsu})        & 4.31 & \textbf{\color{poscolor}8.76$\times$} & 10.00 & \textbf{\color{poscolor}4.01$\times$} & 14.58 & \textbf{\color{poscolor}2.98$\times$} & 116.18 & \color{negcolor}0.62$\times$ \\
& Ours$^{*}$ (Fig. \ref{malpsu1})   & 4.25 & \textbf{\color{poscolor}8.88$\times$} & 9.98 & \textbf{\color{poscolor}4.02$\times$} & 14.51 & \textbf{\color{poscolor}2.99$\times$} & 116.15 & \color{negcolor}0.62$\times$ \\
& Ours$^\dagger$ (Fig. \ref{malpsu})    & 4.52 & \textbf{\color{poscolor}8.34$\times$} & 10.24 & \textbf{\color{poscolor}3.92$\times$} & 14.66 & \textbf{\color{poscolor}2.96$\times$} & 115.17 & \color{negcolor}0.63$\times$ \\
& Ours$^\dagger$ (Fig. \ref{malpsu1})  & 4.59 & \textbf{\color{poscolor}8.21$\times$} & 10.46 & \textbf{\color{poscolor}3.84$\times$} & 14.51 & \textbf{\color{poscolor}2.99$\times$} & 115.15 & \color{negcolor}0.63$\times$ \\
\midrule

% --- 2^20 组 ---
\Block{5-1}{$2^{20}$} 
& PGT26 \cite{pgt26} & 155.48 & 1.00$\times$ & 165.05 & 1.00$\times$ & 175.91 & 1.00$\times$ & 288.02 & 1.00$\times$ \\
& Ours$^{*}$ (Fig. \ref{malpsu})        & 18.48 & \textbf{\color{poscolor}8.41$\times$} & 38.03 & \textbf{\color{poscolor}4.34$\times$} & 56.60 & \textbf{\color{poscolor}3.11$\times$} & 465.64 & \color{negcolor}0.62$\times$ \\
& Ours$^{*}$ (Fig. \ref{malpsu1})  & 17.66 & \textbf{\color{poscolor}8.81$\times$} & 38.07 & \textbf{\color{poscolor}4.34$\times$} & 55.11 & \textbf{\color{poscolor}3.19$\times$} & 465.52 & \color{negcolor}0.62$\times$ \\
& Ours$^\dagger$ (Fig. \ref{malpsu})    & 18.31 & \textbf{\color{poscolor}8.49$\times$} & 37.60 & \textbf{\color{poscolor}4.39$\times$} & 56.82 & \textbf{\color{poscolor}3.10$\times$} & 462.10 & \color{negcolor}0.62$\times$ \\
& Ours$^\dagger$ (Fig. \ref{malpsu1})  & 18.32 & \textbf{\color{poscolor}8.49$\times$} & 37.91 & \textbf{\color{poscolor}4.35$\times$} & 55.44 & \textbf{\color{poscolor}3.17$\times$} & 461.98 & \color{negcolor}0.62$\times$ \\
\bottomrule
\end{NiceTabular}
}
\end{table*}

\subsection{Evaluation for Q1}

Table~\ref{full-performance} compares our two malicious-sender-secure protocols (Figures~\ref{malpsu} and~\ref{malpsu1}) with PGT26~\cite{pgt26} for $n \in \{2^{12},2^{14},2^{16},2^{18},2^{20}\}$. Across these sizes, the performance gain comes mainly from the substantially lower computation cost of our protocols. In LAN, this advantage becomes more pronounced as the set size increases. For example, at $n=2^{20}$, the best running time drops from $155.48$ to $17.66$ seconds, an $8.81\times$ speedup. In WAN, our protocols incur higher communication overhead, which makes them slower at $n=2^{12}$ because communication constitutes a large fraction of the total cost. From $n=2^{14}$ onward, however, the computation saving offsets the additional network cost. The peak speedups reach $3.19\times$ at $100$ Mbps and $4.39\times$ at $200$ Mbps.

The two constructions share the same full-value indexed equality encoding but use different output mechanisms. The open-output construction evaluates the indexed values with RsOPRF and lets $\mathcal{P}_2$ compare tags locally, whereas the secret-shared construction hashes the indexed values locally and compares the short tags inside GMW before EQOTE. The choice between the RR22~\cite{rr22} and BPSY23~\cite{bpsy23} OKVS constructions also has little effect on running time because their computation costs are close. Their main difference is that BPSY23 has an approximately $0.2$ lower redundancy rate. Since our protocols transmit only one protocol OKVS, the resulting communication difference remains marginal, amounting to about $3$ MB even at $n=2^{20}$.

Thus, all four malicious-sender-secure variants have comparable performance and outperform PGT26 for $n\ge 2^{14}$ in every tested setting.

\begin{table*}[!t]
\centering
\caption{Performance comparison with multiple baselines under different network settings (Normalized to TBZ$^+$25 \cite{tbz25}). Values in \textbf{\color{poscolor}blue} indicate speedup, while \color{negcolor}red \normalcolor indicate increased overhead. $^*$ and $^\dagger$ denote OKVS instantiated with RR22 \cite{rr22} and BPSY23 \cite{bpsy23}. ``$-$'' indicates that the corresponding experiment either terminated due to a segmentation fault or exceeded the memory limit. The RTT is fixed at $20$ ms and the packet loss rate is set to zero.}
\label{tbz-baseline-comparison}
%\renewcommand{\arraystretch}{1.2}

\resizebox{\textwidth}{!}{
\begin{NiceTabular}{ll cc cc cc cc}[
  code-before = {
    \rowcolor{headerblue}{1,2}          % 前两行表头背景
    \rowcolors{3}{white}{rowgray}        % 从第三行开始斑马纹
  }
]
\toprule
% --- 第一行表头：使用 \Block 确保水平和垂直居中 ---
\Block{2-1}{\textcolor{white}{\textbf{Input Size ($n$)}}} & \Block{2-1}{\textcolor{white}{\textbf{Protocols}}} & \Block{1-2}{\textcolor{white}{\textbf{LAN}}} & & \Block{1-2}{\textcolor{white}{\textbf{WAN (200 Mbps)}}} & & \Block{1-2}{\textcolor{white}{\textbf{WAN (100 Mbps)}}} & & \Block{1-2}{\textcolor{white}{\textbf{Communication}}} & \\
\cmidrule(lr){3-4} \cmidrule(lr){5-6} \cmidrule(lr){7-8} \cmidrule(lr){9-10}

% --- 第二行表头：填入剩余列标题 ---
& & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Com (MB)}} & \textcolor{white}{\textbf{Ratio}} \\
\midrule

% --- 2^12 组 ---
\Block{5-1}{$2^{12}$} 
& TBZ$^+$25 \cite{tbz25} & 0.76 & 1.00$\times$ & 1.24 & 1.00$\times$ & 1.28 & 1.00$\times$ & 1.71 & 1.00$\times$ \\
& JSZG24 \cite{jszg24}    & 1.10 & \color{negcolor}0.69$\times$ & 2.60 & \color{negcolor}0.48$\times$ & 2.92 & \color{negcolor}0.44$\times$ & 8.60 & \color{negcolor}0.20$\times$ \\
& CSSW25 \cite{cssw25}   & 0.91 & \color{negcolor}0.84$\times$ & 2.73 & \color{negcolor}0.45$\times$ & 2.74 & \color{negcolor}0.47$\times$ & 1.89 & \color{negcolor}0.91$\times$ \\
& Ours$^*$ (Fig. \ref{semipsu})    & 0.11 & \textbf{\color{poscolor}6.91$\times$} & 0.91 & \textbf{\color{poscolor}1.36$\times$} & 0.95 & \textbf{\color{poscolor}1.35$\times$} & 1.61 & \textbf{\color{poscolor}1.06$\times$} \\
& Ours$^\dagger$ (Fig. \ref{semipsu}) & 0.11 & \textbf{\color{poscolor}6.91$\times$} & 0.86 & \textbf{\color{poscolor}1.44$\times$} & 0.96 & \textbf{\color{poscolor}1.33$\times$} & 1.56 & \textbf{\color{poscolor}1.10$\times$} \\
\midrule

% --- 2^14 组 ---
\Block{5-1}{$2^{14}$} 
& TBZ$^+$25 \cite{tbz25} & 2.04 & 1.00$\times$ & 2.71 & 1.00$\times$ & 2.86 & 1.00$\times$ & 4.76 & 1.00$\times$ \\
& JSZG24 \cite{jszg24}    & 1.29 & \textbf{\color{poscolor}1.58$\times$} & 3.94 & \color{negcolor}0.69$\times$ & 5.33 & \color{negcolor}0.54$\times$ & 32.92 & \color{negcolor}0.14$\times$ \\
& CSSW25 \cite{cssw25}    & 1.67 & \textbf{\color{poscolor}1.22$\times$} & 3.34 & \color{negcolor}0.81$\times$ & 3.53 & \color{negcolor}0.81$\times$ & 4.95 & \color{negcolor}0.96$\times$ \\
& Ours$^*$ (Fig. \ref{semipsu})    & 0.35 & \textbf{\color{poscolor}5.83$\times$} & 1.36 & \textbf{\color{poscolor}1.99$\times$} & 1.60 & \textbf{\color{poscolor}1.79$\times$} & 6.05 & \color{negcolor}0.79$\times$ \\
& Ours$^\dagger$ (Fig. \ref{semipsu}) & 0.34 & \textbf{\color{poscolor}6.00$\times$} & 1.34 & \textbf{\color{poscolor}2.02$\times$} & 1.66 & \textbf{\color{poscolor}1.72$\times$} & 5.94 & \color{negcolor}0.80$\times$ \\
\midrule

% --- 2^16 组 ---
\Block{5-1}{$2^{16}$} 
& TBZ$^+$25 \cite{tbz25} & 7.08 & 1.00$\times$ & 8.41 & 1.00$\times$ & 8.87 & 1.00$\times$ & 16.75 & 1.00$\times$ \\
& JSZG24 \cite{jszg24}    & 2.31 & \textbf{\color{poscolor}3.06$\times$} & 9.30 & \color{negcolor}0.90$\times$ & 15.03 & \color{negcolor}0.59$\times$ & 137.42 & \color{negcolor}0.12$\times$ \\
& CSSW25 \cite{cssw25}    & 5.75 & \textbf{\color{poscolor}1.23$\times$} & 6.75 & \textbf{\color{poscolor}1.25$\times$} & 7.54 & \textbf{\color{poscolor}1.18$\times$} & 16.04 & \textbf{\color{poscolor}1.04$\times$} \\
& Ours$^*$ (Fig. \ref{semipsu})    & 1.53 & \textbf{\color{poscolor}4.63$\times$} & 3.35 & \textbf{\color{poscolor}2.51$\times$} & 4.21 & \textbf{\color{poscolor}2.11$\times$} & 23.63 & \color{negcolor}0.71$\times$ \\
& Ours$^\dagger$ (Fig. \ref{semipsu}) & 1.52 & \textbf{\color{poscolor}4.66$\times$} & 3.29 & \textbf{\color{poscolor}2.56$\times$} & 4.14 & \textbf{\color{poscolor}2.14$\times$} & 23.32 & \color{negcolor}0.72$\times$ \\
\midrule

% --- 2^18 组 ---
\Block{5-1}{$2^{18}$} 
& TBZ$^+$25 \cite{tbz25} & 27.97 & 1.00$\times$ & 30.78 & 1.00$\times$ & 33.99 & 1.00$\times$ & 65.42 & 1.00$\times$ \\
& JSZG24 \cite{jszg24}    & 7.45 & \textbf{\color{poscolor}3.75$\times$} & 31.69 & \color{negcolor}0.97$\times$ & 54.87 & \color{negcolor}0.62$\times$ & 577.73 & \color{negcolor}0.11$\times$ \\
& CSSW25 \cite{cssw25}    & 33.64 & \color{negcolor}0.83$\times$ & 35.39 & \color{negcolor}0.87$\times$ & 37.31 & \color{negcolor}0.91$\times$ & 62.23 & \textbf{\color{poscolor}1.05$\times$} \\
& Ours$^*$ (Fig. \ref{semipsu})    & 4.18 & \textbf{\color{poscolor}6.69$\times$} & 8.69 & \textbf{\color{poscolor}3.54$\times$} & 12.17 & \textbf{\color{poscolor}2.79$\times$} & 94.92 & \color{negcolor}0.69$\times$ \\
& Ours$^\dagger$ (Fig. \ref{semipsu}) & 4.13 & \textbf{\color{poscolor}6.77$\times$} & 8.54 & \textbf{\color{poscolor}3.60$\times$} & 11.92 & \textbf{\color{poscolor}2.85$\times$} & 93.91 & \color{negcolor}0.70$\times$ \\
\midrule

% --- 2^20 组 ---
\Block{5-1}{$2^{20}$} 
& TBZ$^+$25 \cite{tbz25} & 118.41 & 1.00$\times$ & 123.83 & 1.00$\times$ & 134.06 & 1.00$\times$ & 262.96 & 1.00$\times$ \\
& JSZG24 \cite{jszg24}    & 43.01  & \textbf{\color{poscolor}2.75$\times$} & 124.46 & \color{negcolor}0.99$\times$ & 227.16 & \color{negcolor}0.59$\times$ & 2430.47 & \color{negcolor}0.11$\times$ \\
& CSSW25 \cite{cssw25}    & -- & -- & -- & -- & -- & -- & -- & -- \\
& Ours$^*$ (Fig. \ref{semipsu})    & 17.37  & \textbf{\color{poscolor}6.82$\times$} & 32.69  & \textbf{\color{poscolor}3.79$\times$} & 46.75  & \textbf{\color{poscolor}2.87$\times$} & 382.35 & \color{negcolor}0.69$\times$ \\
& Ours$^\dagger$ (Fig. \ref{semipsu}) & 17.80  & \textbf{\color{poscolor}6.65$\times$} & 32.51  & \textbf{\color{poscolor}3.81$\times$} & 46.66  & \textbf{\color{poscolor}2.87$\times$} & 378.81 & \color{negcolor}0.69$\times$ \\
\bottomrule
\end{NiceTabular}
}
\end{table*}

\subsection{Evaluation for Q2}

Table~\ref{tbz-baseline-comparison} compares the semi-honest construction in Figure~\ref{semipsu} with JSZG24, CSSW25, and TBZ$^{+}$25~\cite{jszg24,cssw25,tbz25}. Against TBZ$^{+}$25, its LAN speedup ranges from $4.63\times$ to $6.91\times$ over all tested sizes. At $n=2^{20}$, the two OKVS variants take $17.37$ and $17.80$ seconds, compared with $118.41$ seconds for TBZ$^{+}$25. The comparison with the other baselines reveals different bottlenecks. JSZG24 remains competitive in LAN but communicates $2.4$ GB at this size, causing its communication cost to dominate in bandwidth-limited WAN settings. CSSW25 communicates less on smaller inputs but does not complete the $n=2^{20}$ case because of an out-of-memory error or segmentation fault. By contrast, both of our variants complete every evaluated input size and communicate about $380$ MB at $n=2^{20}$. Although this is more than TBZ$^{+}$25, the substantially lower computation cost more than compensates for the additional communication. Consequently, for $n\ge 2^{14}$, our variants achieve WAN speedups of up to $3.81\times$ at $200$ Mbps and $2.87\times$ at $100$ Mbps.

These results answer \textbf{Q2}: the semi-honest construction is faster than all three baselines in LAN and remains faster for $n\ge 2^{14}$ in both WAN settings.

\subsection{Evaluation for Q3}

For \textbf{Q3}, we vary bandwidth, RTT, and packet loss while comparing with prior protocols~\cite{jszg24,cssw25,tbz25,pgt26}. When one parameter varies, the others remain at $200$ Mbps bandwidth, $20$ ms RTT, and $0\%$ packet loss.

Figure~\ref{figres} reports the results for $n=2^{20}$ under the tested RTT, bandwidth, and packet-loss settings. The light-blue region directly marks the absolute running-time reduction of our protocol relative to the best baseline in each setting.

In the malicious-sender setting, PGT26~\cite{pgt26} stays near $165$--$175$ seconds across the bandwidth sweep, indicating that its running time is dominated by local computation and benefits little from additional bandwidth. Our running time instead falls smoothly from about $90$ seconds at $50$ Mbps to about $30$ seconds at $300$ Mbps (Figure~\ref{bd1}). At $50$ Mbps, our protocol is still nearly twice as fast. At an RTT of $320$ ms, it takes about $110$ seconds, compared with nearly $190$ seconds for PGT26 (Figure~\ref{rtt1}). Both protocols vary little over the tested packet-loss rates, with an absolute gap of about $130$ seconds (Figure~\ref{loss1}).

In the semi-honest setting, TBZ$^{+}$25~\cite{tbz25} has a relatively flat but consistently higher running time. Its interaction and communication costs make JSZG24~\cite{jszg24} more sensitive to adverse networks: it exceeds $400$ seconds at $50$ Mbps and leaves the plotted range when the RTT reaches $160$ ms. Our protocol remains the fastest across both sweeps (Figures~\ref{rtt2} and~\ref{bd2}); its packet-loss curve is also the lowest and essentially flat (Figure~\ref{loss2}).

The advantage therefore persists across the tested bandwidth, RTT, and packet-loss settings, answering \textbf{Q3}.

\section{Conclusion}

In this paper, we present the first linear-complexity malicious-sender-secure PSU protocol that relies only on symmetric-key operations, except for base OTs. We also give its semi-honest variant. Experimental results show that our protocols are consistently faster than existing state-of-the-art PSU protocols in both the malicious and semi-honest settings, as well as under diverse network conditions. Our work represents a new milestone for PSU, showing that malicious-sender security in the one-way setting can be achieved without resorting to expensive public-key operations.


\section*{Ethical Considerations}

This work designs and evaluates cryptographic PSU protocols. The experiments use only synthetically generated random strings and involve no human subjects, personally identifiable information, or sensitive datasets. PSU is a dual-use privacy technology that supports privacy-preserving data collaboration but could also be misused to conceal illicit data sharing. Our analysis addresses protocol-level security in the stated models. Deployments must separately mitigate implementation-level leakage, including timing and power side channels.

\section*{Open Science}

The C++ implementation used in our evaluation is publicly available in an anonymized repository at \url{https://anonymous.4open.science/r/onemalpsu-80F5}.

\bibliographystyle{plainurl}
\bibliography{paper}

\appendix
\section{OT Preliminaries}
\label{sec:ot-preliminaries}

We use oblivious transfer (OT)~\cite{r05} and OT extension (OTE)~\cite{iknp03,kos15,rrt23} to batch the required transfers. Figure~\ref{figote} defines $\mathcal{F}_{\mathsf{OTE}}$, and Figure~\ref{figeqote} defines EQOTE, whose receiver choice is Boolean-shared between the parties.

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=black,
    arc=0mm,
    boxrule=0.5pt,
    left=6pt,
    right=6pt,
    top=4pt,
    bottom=4pt,
    sharp corners,
    width=\linewidth,
    enhanced
]
    \noindent \textsc{Parameters}: Let $n$ be the number of OT instances.

    \noindent \textsc{Functionality}:
    \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
        \item Wait for $\{(m_{i,0}, m_{i,1})\}_{i\in[n]}$ from the sender and $\{e_1,\dots,e_n\}\in \{0,1\}^n$ from the receiver.
        \item Send $z_i = m_{i,e_i}$ to the receiver for each $i \in [n]$.
    \end{itemize}
\end{tcolorbox}
\caption{Ideal functionality $\mathcal{F}_{\mathsf{OTE}}$ for OTE.}
\label{figote}
\end{figure}

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=black,
    arc=0mm,
    boxrule=0.5pt,
    left=6pt,
    right=6pt,
    top=4pt,
    bottom=4pt,
    sharp corners,
    width=\linewidth,
    enhanced
]
    \noindent \textsc{Parameters}: Let $n$ be the number of OT instances.

    \noindent \textsc{Functionality}:
    \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
        \item Wait for $\{(m_{i,0}, m_{i,1})\}_{i\in[n]}$ and $\{\langle e_1 \rangle_1, \dots, \langle e_n \rangle_1\}\in \{0,1\}^n$ from $\mathcal{P}_1$.
        \item Wait for $ \{\langle e_1 \rangle_2, \dots, \langle e_n \rangle_2\}\in \{0,1\}^n$ from $\mathcal{P}_2$.
        \item Send $z_i = m_{i, \langle e_i \rangle_1 \oplus \langle e_i \rangle_2}$ to $\mathcal{P}_2$ for each $i \in [n]$.
    \end{itemize}
\end{tcolorbox}
\caption{Ideal functionality $\mathcal{F}_{\mathsf{EQOTE}}$ for EQOTE.}
\label{figeqote}
\end{figure}

\section{The ESSMQRPMT Protocol}
\label{app:ssmqrpmt}

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=gray!60,
    arc=0mm,
    boxrule=0.5pt,
    left=6pt,
    right=6pt,
    top=4pt,
    bottom=4pt,
    sharp corners,
    width=\linewidth,
    enhanced
]
\textbf{Input}: The sender $\mathcal{P}_1$ holds a private set $X$, and the receiver $\mathcal{P}_2$ holds a private set $Y$.\\
\textbf{Output}: $\mathcal{P}_1$ outputs shares $\langle E\rangle_1=(\langle e_1\rangle_1,\ldots,\langle e_n\rangle_1)\in\{0,1\}^{n}$ and $\langle X^\prime\rangle_1=\{\langle F^{\mathsf{sso}}(k^\mathsf{sso},x)\rangle_1\mid x\in X\}$. $\mathcal{P}_2$ outputs shares $\langle E\rangle_2=(\langle e_1\rangle_2,\ldots,\langle e_n\rangle_2)\in\{0,1\}^{n}$ and $\langle X^\prime\rangle_2=\{\langle F^{\mathsf{sso}}(k^\mathsf{sso},x)\rangle_2\mid x\in X\}$ such that for each $i$, $\langle e_i\rangle_1\oplus \langle e_i\rangle_2=1$ if and only if $x_i\in Y$.\\
\textbf{Common}: An OKVS construction $(\mathsf{Encode},\mathsf{Decode})$, $F^\mathsf{sso}: \{0,1\}^{4\kappa} \times \{0,1\}^\ell \rightarrow \{0,1\}^{\mathsf{out2}}$ and the ideal functionalities $\mathcal{F}_{\mathsf{SSOPRF}}$, $\mathcal{F}_{\mathsf{SSPEQT}}$.
\begin{enumerate}[leftmargin=*, itemindent=0em,itemsep=0.0em]
\item Execute the first $\ref{stepmqrpmt}$ steps of Figure~\ref{mqrpmt}.
\item For each $i\in[n]$, $\mathcal{P}_1$ inputs $q_{i,1}$ and $\mathcal{P}_2$ inputs $q_{i,2}$ to invoke the ideal functionality $\mathcal{F}_{\mathsf{SSPEQT}}$. $\mathcal{P}_1$ and $\mathcal{P}_2$ receive outputs $\langle e_i\rangle_1$ and $\langle e_i\rangle_2$, respectively.
\item $\mathcal{P}_1$ outputs $\langle E\rangle_1$ and $\langle X^\prime\rangle_1$, and $\mathcal{P}_2$ outputs $\langle E\rangle_2$ and $\langle X^\prime\rangle_2$.
\end{enumerate}
\end{tcolorbox}
\caption{Our linear ESSMQRPMT protocol.}
\label{ssmqrpmt}
\end{figure}

ESSMQRPMT follows EMQRPMT but invokes the secret-shared indexed-hash equality protocol. The parties obtain Boolean shares $(\langle E\rangle_1,\langle E\rangle_2)$ instead of revealing $E$ to $\mathcal{P}_2$ during execution. A malicious $\mathcal{P}_1$ may suppress a member coordinate, while making a nonmember coordinate reconstruct to $1$ requires guessing the hidden comparison tag. Appendix~\ref{securitysecmq} proves sender-view privacy and this one-sided soundness property.

\section{Semi-Honest PSU Construction}
\label{semi-honest-construction}

Figure~\ref{semipsu} gives the semi-honest protocol, which omits the consistency mechanisms needed against a malicious sender.

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,           % 背景色
    colframe=gray!60,        % 边框颜色
    arc=0mm,                 % 直角
    boxrule=0.5pt,           % 边框粗细
    left=10pt,               % 左边距
    right=10pt,              % 右边距
    top=8pt,                 % 上边距
    bottom=8pt,              % 下边距
    sharp corners,           % 强制直角
    width=0.95\linewidth,    % 盒宽度
    enhanced                 % 启用高级渲染
]
\textbf{Input}: The sender $\mathcal{P}_1$ holds a private set $X$, and the receiver $\mathcal{P}_2$ holds a private set $Y$.\\
\textbf{Output}: The receiver $\mathcal{P}_2$ outputs the union $X \cup Y$.\\
\textbf{Common}: The fixed PRF family $F^\mathsf{sso}$ and the ideal functionalities $\mathcal{F}_{\mathsf{ESSMQRPMT}}$ and $\mathcal{F}_{\mathsf{EQOTE}}$.
\begin{enumerate}[leftmargin=*, itemindent=0em,itemsep=0.0em]
\item $\mathcal{P}_1$ first randomly permutes its input vector $X$.
\item Let $X=(x_1,\ldots,x_n)$. Party $\mathcal{P}_2$ samples $k^\mathsf{sso}\leftarrow\{0,1\}^{4\kappa}$. The parties invoke $\mathcal{F}_{\mathsf{ESSMQRPMT}}$ with inputs $X$ and $(Y,k^\mathsf{sso})$, respectively. They receive shares $\langle E\rangle_1=(\langle e_1\rangle_1,\ldots,\langle e_n\rangle_1)\in\{0,1\}^{n}$ and $\langle E\rangle_2=(\langle e_1\rangle_2,\ldots,\langle e_n\rangle_2)\in\{0,1\}^{n}$ such that for each $i$,
$\langle e_i\rangle_1\oplus \langle e_i\rangle_2=1$ if and only if $x_i\in Y$. They discard the SSOPRF shares returned by this invocation.
    
\item $\mathcal{P}_1$ inputs the set $\{(x_i,\bot)\}_{i\in[n]}$ and $\langle E\rangle_1$, while $\mathcal{P}_2$ inputs $\langle E\rangle_2$ to invoke the ideal functionality $\mathcal{F}_{\mathsf{EQOTE}}$. $\mathcal{P}_2$ receives $Z$.

\item $\mathcal{P}_2$ outputs the union $X \cup Y = Y \cup Z$.
\end{enumerate}
\end{tcolorbox}
\caption{Semi-honest PSU protocol preventing during-execution leakage.}
\label{semipsu}
\end{figure}

The protocol omits the outer OPRF blinding and does not reuse SSOPRF shares across phases. It retains only the Boolean shares of $E$ returned by ESSMQRPMT and inputs them directly to $\mathcal{F}_{\mathsf{EQOTE}}$. The protocol has $O(n)$ complexity and prevents during-execution leakage. Appendices~\ref{sec:complexity-analysis} and~\ref{proofpsusec} give the complexity and security analyses, respectively.

\section{Complexity Analysis}
\label{sec:complexity-analysis}

We analyze Figure~\ref{malpsu} for $n=|X|=|Y|$ and $\ell$-bit items. The variant in Figure~\ref{malpsu1} replaces EMQRPMT and OTE with ESSMQRPMT and EQOTE, respectively, without changing the asymptotic costs.

\textbf{Computational complexity}. The protocol uses $O(n)$ symmetric-key operations and no public-key operations beyond base OTs.
\textbf{OPRF and SSOPRF}. The outer batch of $n$ OPRF evaluations instantiated with RR22 or CM20~\cite{rr22,cm20} costs $O(n)$ symmetric-key operations. Both equality output modes use one additional $n$-input OPRF batch, which also costs $O(n)$. The SSOPRF retains the alternating-moduli evaluator, role-reversed OTs, and random ternary OTs of APRR24~\cite{aprr24}. It adds a one-sided authenticated random-input correlation, an authenticated random ternary choice, and two batched checks using techniques from ABHNS26~\cite{abbk26}. For fixed PRF parameters, the public corrections and sparse linear maps cost $O(n)$. Party $\mathcal{P}_2$ also performs $n$ local evaluations of each PRF on $Y$.

\textbf{OKVS operations}. With linear-time OKVS constructions such as RR22~\cite{rr22} or BPSY23~\cite{bpsy23}, $\mathcal{P}_2$ encodes $n$ key-value pairs in $O(n)$ time. Party $\mathcal{P}_1$ performs $n$ decodings, each using $O(1)$ memory accesses and XOR operations, for $O(n)$ total time.

\textbf{PEQT, SSPEQT, and OTE}. PEQT performs one OPRF evaluation and a constant number of hashes per coordinate. SSPEQT performs one indexed hash of each full comparison value and compares the $w$-bit tags with $O(nw)$ authenticated-GMW AND gates; it does not invoke the equality OPRF. The OTE protocol transfers $n$ strings of length $\ell + \mathsf{out1} + \mathsf{out2}$ and therefore also requires $O(n)$ symmetric operations.
The total computational complexity of each party is $O(n(\mathsf{out2}+w+\kappa))=O(n)$ for fixed $\mathsf{out2}$, $w$, and $\kappa$.

\textbf{Communication complexity}. We sum the communication of the constituent protocols.
\textbf{OPRF and SSOPRF}. The OPRF evaluation requires transmitting $O(n \kappa)$ bits. In addition to the APRR24 correlations, SSOPRF transmits one input correction and one ternary-choice correction per coordinate, together with the one-sided authentication material and two batched checks. Its communication is $O(n)$ for fixed alternating-moduli dimensions and security parameter.

\textbf{OKVS transmission}. For redundancy rate $\epsilon$ and encoding length $m=\epsilon n$, the OKVS payload contains $\epsilon n\mathsf{out2}=O(n\mathsf{out2})$ bits.

\textbf{PEQT, SSPEQT, and OTE}. The indexed OPRF equality core used by PEQT communicates $O(n\kappa)$ bits and PEQT sends $nw$ tag bits. SSPEQT sends only a constant-size session identifier outside the $O(nw\kappa)$ authenticated tag comparison. The final OTE phase transfers strings of length $\ell + \mathsf{out1} + \mathsf{out2}$, yielding an overhead of $O(n \cdot (\ell + \mathsf{out1} + \mathsf{out2}))$.

The total communication is $O(n((\mathsf{out2}+w)\kappa+\ell+\mathsf{out1}))=O(n)$ when $\ell$, $w$, $\kappa$, $\mathsf{out1}$, and $\mathsf{out2}$ are fixed independently of $n$.

\textbf{Round complexity}. Appendix~\ref{round} derives the round count from the sequential OPRF, SSOPRF, equality-test, and transfer stages.

\section{Extending MQRPMT to PSO}
\label{secpso}

EMQRPMT preserves the membership output of MQRPMT and therefore supports the PSO extensions of CZZ$^{+}$24~\cite{czz24}. Figures~\ref{figpsi_variants} and~\ref{pso} define their functionality and protocols. Replacing MQRPMT with EMQRPMT is the only change from CZZ$^{+}$24, so security follows from the semi-honest security of EMQRPMT and the argument of CZZ$^{+}$24. We report the resulting computation--communication trade-offs below.

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,
    colframe=black,
    arc=0mm,
    boxrule=0.5pt,
    left=6pt,
    right=6pt,
    top=4pt,
    bottom=4pt,
    sharp corners,
    width=\linewidth,
    enhanced
]
    \noindent \textsc{Parameters}: Input size $n$, item length $\ell$, and two parties: sender $\mathcal{P}_1$ and receiver $\mathcal{P}_2$.

    \noindent \textsc{Functionality}:
    \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
        \item Wait for a set $X = \{x_1, \dots, x_{n}\} \subset \{0,1\}^\ell$ and a set of values $V = \{v_1, \dots, v_{n}\}$ from $\mathcal{P}_1$.
        \item Wait for a set $Y = \{y_1, \dots, y_{n}\} \subset \{0,1\}^\ell$ from $\mathcal{P}_2$.
        \item Depending on the specific variant, compute and send the following outputs:
        \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
            \item \textbf{PSI}: Send $X \cap Y$ to $\mathcal{P}_2$.
            \item \textbf{PSI-CA}: Send $|X \cap Y|$ to $\mathcal{P}_2$.
            \item \textbf{Card-sum}: Send $|X \cap Y|$ to $\mathcal{P}_2$. Send $|X \cap Y|$ and $S = \sum_{i:x_i \in Y} v_i$ to $\mathcal{P}_1$.
            \item \textbf{Card-secret-sharing}: Generate shares $\langle Z \rangle_1, \langle Z \rangle_2$ such that $\langle z_i \rangle_1 \oplus \langle z_i \rangle_2 = x_i$ if $x_i \in Y$ and $0$ otherwise. Send $|X \cap Y|$ and $\langle Z \rangle_2$ to $\mathcal{P}_2$, and $\langle Z \rangle_1$ to $\mathcal{P}_1$.
        \end{itemize}
    \end{itemize}
\end{tcolorbox}
\caption{Ideal functionality $\mathcal{F}_{\mathsf{PSO}}$ for private set operations beyond PSU.}
\label{figpsi_variants}
\end{figure}

\begin{figure}[htb]
\centering
\begin{tcolorbox}[
    colback=white,           % 背景色
    colframe=gray!60,        % 边框颜色
    arc=0mm,                 % 直角
    boxrule=0.5pt,           % 边框粗细
    left=10pt,               % 左边距
    right=10pt,              % 右边距
    top=8pt,                 % 上边距
    bottom=8pt,              % 下边距
    sharp corners,           % 强制直角
    width=\linewidth,    % 盒宽度
    enhanced                 % 启用高级渲染
]
\textbf{Input}: The sender $\mathcal{P}_1$ holds a private set $X=\{x_1,\ldots,x_n\}$ together with an associated value set $V=\{v_1,\ldots,v_n\}$, and the receiver $\mathcal{P}_2$ holds a private set $Y=\{y_1,\ldots,y_n\}$, where $x_i,y_i\in\{0,1\}^{\ell}$ and $v_i\in\mathbb{Z}_p$. Let $q$ be a sufficiently large integer such that $q \gg n\cdot p$.\\
\textbf{Common}: The fixed PRF family $F^\mathsf{sso}$ and the ideal functionalities $\mathcal{F}_{\mathsf{EMQRPMT}}$ and $\mathcal{F}_{\mathsf{OTE}}$.
\begin{enumerate}[leftmargin=*, itemindent=0em,itemsep=0.0em]
\item Let $X=(x_1,\ldots,x_n)$. Party $\mathcal{P}_2$ samples $k^\mathsf{sso}\leftarrow\{0,1\}^{4\kappa}$. The parties invoke $\mathcal{F}_{\mathsf{EMQRPMT}}$ with inputs $X$ and $(Y,k^\mathsf{sso})$, respectively. Party $\mathcal{P}_2$ receives $E=(e_1,\ldots,e_n)\in\{0,1\}^{n}$ such that $e_i=1$ if and only if $x_i\in Y$.
\item \begin{itemize}[leftmargin=*, itemindent=0em,itemsep=0.0em]
  \item \textbf{PSI-CA}: $\mathcal{P}_2$ outputs the Hamming weight of $E$, which equals $|X \cap Y|$.
  \item \textbf{PSI}: $\mathcal{P}_1$ inputs the set $\{(\bot,x)\mid x\in X\}$, while $\mathcal{P}_2$ inputs $E$ to invoke the ideal functionality $\mathcal{F}_{\mathsf{OTE}}$. $\mathcal{P}_2$ receives $Z$. $\mathcal{P}_2$ outputs $Z = X \cap Y$.
  \item \textbf{Card-sum}: $\mathcal{P}_1$ samples $r_i \in \mathbb{Z}_q$ and sets $r'=\sum_{i=1}^{n} r_i \bmod q$. The parties invoke $\mathcal{F}_{\mathsf{OTE}}$ with $\mathcal{P}_1$ holding $\{(r_i,r_i+v_i)\}_{i=1}^{n}$ and $\mathcal{P}_2$ holding $E$. Party $\mathcal{P}_2$ obtains $S'=\sum_{i=1}^{n}(r_i+e_i\cdot v_i)\bmod q$ and sends $S'$ and the Hamming weight of $E$ to $\mathcal{P}_1$, which computes $S=(S'-r')\bmod q$.
  \item \textbf{Card-secret-sharing}: $\mathcal{P}_1$ samples $r_i \in \{0,1\}^{\ell}$. The parties invoke $\mathcal{F}_{\mathsf{OTE}}$ with $\mathcal{P}_1$ holding $\{(r_i,\,r_i \oplus x_i)\}_{i=1}^{n}$ and $\mathcal{P}_2$ holding $E$. Party $\mathcal{P}_2$ obtains $Z$, so $(r_i,z_i)$ share each intersection element.
\end{itemize}
\end{enumerate}
\end{tcolorbox}
\caption{PSO protocols from MQRPMT beyond PSU.}
\label{pso}
\end{figure}



\begin{table*}[htbp]
\centering
\caption{Performance comparison between CZZ$^+$24 \cite{czz24} and our PSI-CA under different network settings (Normalized to CZZ$^+$24). Values in \textbf{\color{poscolor}blue} indicate speedup, while \color{negcolor}red \normalcolor indicate increased overhead.}
\label{tab:czz-vs-psica}
%\renewcommand{\arraystretch}{1.2}

\resizebox{\textwidth}{!}{
\begin{NiceTabular}{ll cc cc cc cc}[
  code-before = {
    \rowcolor{headerblue}{1,2}          % 前两行表头背景
    \rowcolors{3}{white}{rowgray}        % 从第三行开始斑马纹
  }
]
\toprule
% --- 第一行表头 ---
\Block{2-1}{\textcolor{white}{\textbf{Input Size ($n$)}}} & \Block{2-1}{\textcolor{white}{\textbf{Protocol}}} & \Block{1-2}{\textcolor{white}{\textbf{LAN}}} & & \Block{1-2}{\textcolor{white}{\textbf{WAN (200Mbps)}}} & & \Block{1-2}{\textcolor{white}{\textbf{WAN (100Mbps)}}} & & \Block{1-2}{\textcolor{white}{\textbf{Communication}}} & \\
\cmidrule(lr){3-4} \cmidrule(lr){5-6} \cmidrule(lr){7-8} \cmidrule(lr){9-10}

% --- 第二行表头 ---
& & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Com (MB)}} & \textcolor{white}{\textbf{Ratio}} \\
\midrule

% --- 2^12 组 ---
\Block{2-1}{$2^{12}$} 
& CZZ$^+$24 \cite{czz24} & 0.30 & 1.00$\times$ & 0.42 & 1.00$\times$ & 0.37 & 1.00$\times$ & 0.03 & 1.00$\times$ \\
& PSI-CA                & 0.77 & \color{negcolor}0.39$\times$ & 0.78 & \color{negcolor}0.54$\times$ & 0.83 & \color{negcolor}0.44$\times$ & 1.45 & \color{negcolor}0.02$\times$ \\
\midrule

% --- 2^16 组 ---
\Block{2-1}{$2^{16}$} 
& CZZ$^+$24 \cite{czz24} & 4.35 & 1.00$\times$ & 4.63 & 1.00$\times$ & 4.68 & 1.00$\times$ & 4.45 & 1.00$\times$ \\
& PSI-CA                & 2.63 & \textbf{\color{poscolor}1.66$\times$} & 3.19 & \textbf{\color{poscolor}1.45$\times$} & 3.88 & \textbf{\color{poscolor}1.21$\times$} & 21.13 & \color{negcolor}0.21$\times$ \\
\midrule

% --- 2^20 组 ---
\Block{2-1}{$2^{20}$} 
& CZZ$^+$24 \cite{czz24} & 69.10 & 1.00$\times$ & 72.11 & 1.00$\times$ & 74.86 & 1.00$\times$ & 71.20 & 1.00$\times$ \\
& PSI-CA                & 20.43 & \textbf{\color{poscolor}3.38$\times$} & 30.80 & \textbf{\color{poscolor}2.34$\times$} & 42.29 & \textbf{\color{poscolor}1.77$\times$} & 342.45 & \color{negcolor}0.21$\times$ \\
\bottomrule
\end{NiceTabular}
}
\end{table*}

\begin{table*}[htbp]
\centering
\caption{Performance comparison between CZZ$^+$24 \cite{czz24} and our PSI under different network settings (Normalized to CZZ$^+$24). Values in \textbf{\color{poscolor}blue} indicate speedup, while \color{negcolor}red \normalcolor values indicate increased overhead.}
\label{tab:czz-vs-psi-updated}
%\renewcommand{\arraystretch}{1.2}

\resizebox{\textwidth}{!}{
\begin{NiceTabular}{ll cc cc cc cc}[
  code-before = {
    \rowcolor{headerblue}{1,2}          % 前两行表头背景
    \rowcolors{3}{white}{rowgray}        % 从第三行开始斑马纹
  }
]
\toprule
% --- 第一行表头：使用 \Block 确保水平和垂直居中 ---
\Block{2-1}{\textcolor{white}{\textbf{Input Size ($n$)}}} & \Block{2-1}{\textcolor{white}{\textbf{Protocol}}} & \Block{1-2}{\textcolor{white}{\textbf{LAN}}} & & \Block{1-2}{\textcolor{white}{\textbf{WAN (200Mbps)}}} & & \Block{1-2}{\textcolor{white}{\textbf{WAN (100Mbps)}}} & & \Block{1-2}{\textcolor{white}{\textbf{Communication}}} & \\
\cmidrule(lr){3-4} \cmidrule(lr){5-6} \cmidrule(lr){7-8} \cmidrule(lr){9-10}

% --- 第二行表头 ---
& & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Com (MB)}} & \textcolor{white}{\textbf{Ratio}} \\
\midrule

% --- 2^12 组 ---
\Block{2-1}{$2^{12}$} 
& CZZ$^+$24 \cite{czz24} & 0.42 & 1.00$\times$ & 0.47 & 1.00$\times$ & 0.50 & 1.00$\times$ & 0.18 & 1.00$\times$ \\
& PSI                   & 0.90 & \color{negcolor}0.46$\times$ & 0.93 & \color{negcolor}0.50$\times$ & 0.96 & \color{negcolor}0.52$\times$ & 1.61 & \color{negcolor}0.11$\times$ \\
\midrule

% --- 2^16 组 ---
\Block{2-1}{$2^{16}$} 
& CZZ$^+$24 \cite{czz24} & 4.61 & 1.00$\times$ & 4.77 & 1.00$\times$ & 4.49 & 1.00$\times$ & 6.48 & 1.00$\times$ \\
& PSI                   & 2.86 & \textbf{\color{poscolor}1.61$\times$} & 3.41 & \textbf{\color{poscolor}1.40$\times$} & 4.22 & \textbf{\color{poscolor}1.06$\times$} & 23.64 & \color{negcolor}0.27$\times$ \\
\midrule

% --- 2^20 组 ---
\Block{2-1}{$2^{20}$} 
& CZZ$^+$24 \cite{czz24} & 71.05 & 1.00$\times$ & 74.62 & 1.00$\times$ & 78.35 & 1.00$\times$ & 103.23 & 1.00$\times$ \\
& PSI                   & 20.52 & \textbf{\color{poscolor}3.46$\times$} & 32.24 & \textbf{\color{poscolor}2.31$\times$} & 47.13 & \textbf{\color{poscolor}1.66$\times$} & 382.47 & \color{negcolor}0.27$\times$ \\
\bottomrule
\end{NiceTabular}
}
\end{table*}



\begin{table*}[htbp]
\centering
\caption{Performance comparison between CZZ$^+$24 \cite{czz24} and our Card-sum under different network settings (Normalized to CZZ$^+$24).}
\label{tab:czz-vs-cardsum}
%\renewcommand{\arraystretch}{1.2}

\resizebox{\textwidth}{!}{
\begin{NiceTabular}{ll cc cc cc cc}[
  code-before = {
    \rowcolor{headerblue}{1,2}          % 前两行表头背景
    \rowcolors{3}{white}{rowgray}        % 从第三行开始斑马纹
  }
]
\toprule
% --- 第一行表头 ---
\Block{2-1}{\textcolor{white}{\textbf{Input Size ($n$)}}} & \Block{2-1}{\textcolor{white}{\textbf{Protocol}}} & \Block{1-2}{\textcolor{white}{\textbf{LAN}}} & & \Block{1-2}{\textcolor{white}{\textbf{WAN (200Mbps)}}} & & \Block{1-2}{\textcolor{white}{\textbf{WAN (100Mbps)}}} & & \Block{1-2}{\textcolor{white}{\textbf{Communication}}} & \\
\cmidrule(lr){3-4} \cmidrule(lr){5-6} \cmidrule(lr){7-8} \cmidrule(lr){9-10}

% --- 第二行表头 ---
& & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Time (s)}} & \textcolor{white}{\textbf{Ratio}} & \textcolor{white}{\textbf{Com (MB)}} & \textcolor{white}{\textbf{Ratio}} \\
\midrule

% --- 2^12 组 ---
\Block{2-1}{$2^{12}$} 
& CZZ$^+$24 \cite{czz24} & 0.568 & 1.00$\times$ & 0.571 & 1.00$\times$ & 0.587 & 1.00$\times$ & 0.153 & 1.00$\times$ \\
& Card-sum              & 0.917 & \color{negcolor}0.62$\times$ & 0.919 & \color{negcolor}0.62$\times$ & 0.952 & \color{negcolor}0.62$\times$ & 1.611 & \color{negcolor}0.09$\times$ \\
\midrule

% --- 2^16 组 ---
\Block{2-1}{$2^{16}$} 
& CZZ$^+$24 \cite{czz24} & 4.879 & 1.00$\times$ & 5.051 & 1.00$\times$ & 5.161 & 1.00$\times$ & 5.981 & 1.00$\times$ \\
& Card-sum              & 2.881 & \textbf{\color{poscolor}1.69$\times$} & 3.518 & \textbf{\color{poscolor}1.44$\times$} & 4.337 & \textbf{\color{poscolor}1.19$\times$} & 23.638 & \color{negcolor}0.25$\times$ \\
\midrule

% --- 2^20 组 ---
\Block{2-1}{$2^{20}$} 
& CZZ$^+$24 \cite{czz24} & 74.461 & 1.00$\times$ & 77.560 & 1.00$\times$ & 80.983 & 1.00$\times$ & 95.231 & 1.00$\times$ \\
& Card-sum              & 20.414 & \textbf{\color{poscolor}3.65$\times$} & 32.684 & \textbf{\color{poscolor}2.37$\times$} & 46.839 & \textbf{\color{poscolor}1.73$\times$} & 382.472 & \color{negcolor}0.25$\times$ \\
\bottomrule
\end{NiceTabular}
}
\end{table*}

\begin{table}[htbp]
\centering
\caption{Performance evaluation of our Card-secret-sharing protocol under various network settings.}
\label{tab:card-secret-sharing}

\resizebox{\columnwidth}{!}{
\begin{NiceTabular}{l c ccc c}[
  code-before = {
    \rowcolor{headerblue}{1,2}          % 前两行表头背景
    \rowcolors{3}{white}{rowgray}        % 从第三行开始斑马纹
  }
]
\toprule

\Block{2-1}{\textcolor{white}{\textbf{Protocol}}} & \Block{2-1}{\textcolor{white}{\textbf{Size ($n$)}}} & \multicolumn{3}{c}{\textcolor{white}{\textbf{Time (s)}}} & \Block{2-1}{\textcolor{white}{\textbf{Com (MB)}}} \\
\cmidrule(lr){3-5}

& & \textcolor{white}{\textbf{LAN}} & \textcolor{white}{\textbf{WAN (200)}} & \textcolor{white}{\textbf{WAN (100)}} & \\
\midrule

\Block{3-1}{Card-secret-\\sharing} 
& $2^{12}$ & 0.91 & 0.93 & 0.93 & 1.61 \\
& $2^{16}$ & 2.86 & 3.50 & 4.32 & 23.64 \\
& $2^{20}$ & 20.97 & 33.40 & 47.24 & 382.47 \\
\bottomrule
\end{NiceTabular}
}
\end{table}

\textbf{Computation--communication trade-off}. The EMQRPMT-based variants communicate more than CZZ$^+$24 but have lower running time at the two larger set sizes. At $n=2^{12}$, CZZ$^+$24 is faster because the fixed OTE setup cost is not yet amortized. From $n=2^{16}$ onward, all measured LAN and WAN running times favor the EMQRPMT-based variants.

\textbf{PSI and PSI-CA}. At $n=2^{20}$ in LAN, PSI-CA and PSI are $3.38\times$ and $3.46\times$ faster than CZZ$^+$24, respectively (Tables~\ref{tab:czz-vs-psica} and~\ref{tab:czz-vs-psi-updated}). Their measured running times also remain lower in the $100$ Mbps WAN setting.

\textbf{Card-sum}. At $n=2^{20}$, Card-sum is $3.65\times$ faster in LAN and $2.37\times$ and $1.73\times$ faster in the $200$ Mbps and $100$ Mbps WAN settings, respectively (Table~\ref{tab:czz-vs-cardsum}).

\textbf{Card-secret-sharing}. CZZ$^+$24~\cite{czz24} provides no implementation of this variant, so Table~\ref{tab:card-secret-sharing} reports absolute measurements. At $n=2^{20}$, the protocol takes $20.97$ seconds in LAN and communicates $382.47$ MB. Its running time is $33.40$ seconds at $200$ Mbps and $47.24$ seconds at $100$ Mbps.

\section{SSOPRF Protocol and Security}
\label{secssoprf}

The EMQRPMT composition requires the SSOPRF receiver's effective ordered queries to be fixed before the subsequent OKVS message and the two output vectors to reconstruct the PRF evaluations coordinate-wise. Marginal privacy of one share does not enforce these properties against a malicious receiver. Within SSOPRF, $\mathcal{P}_1$ is the receiver holding the query vector and $\mathcal{P}_2$ is the sender holding the key, so a malicious SSOPRF receiver is the malicious PSU sender. We retain the APRR24 evaluator and $\mathcal{F}_{\mathsf{SSOPRF}}$ in Figure~\ref{figssoprf}, adding two checks based on the one-sided authenticated-correlation and cut-and-choose techniques of ABHNS26~\cite{abbk26}.

For one query, the strong alternating-moduli PRF of APRR24~\cite{aprr24} is $F^{\mathsf{sso}}(k,x)=B\mu\bigl(A((G(x\|1))\odot k)\bigr)$, where $G$ and $B$ are public binary linear maps, $A\in\mathbb{F}_3^{\phi\times t}$, $t=4\kappa$, $\phi=256$, and $\mu:\mathbb{F}_3\rightarrow\mathbb{F}_2$ is applied coordinate-wise. The appended $1$ belongs to the strong-PRF encoding. The batch uses one key and independent correlation randomness at each coordinate.

\textbf{Authenticated random-input correlation}. For each coordinate $i$, preprocessing samples a query-length string $\omega_i$, sets $h_i=G(\omega_i\|1)$, and produces $a_i,b_i\in\mathbb{F}_3^t$ satisfying $a_i+b_i=h_i\odot k$. Party $\mathcal{P}_1$ receives $(\omega_i,a_i)$, one-sided authenticated by $\mathcal{P}_2$, which receives $b_i$. This correlation reuses APRR24's role-reversed OTs. At position $j$, $\mathcal{P}_1$ supplies messages $-a_{i,j}$ and $h_{i,j}-a_{i,j}$, and $\mathcal{P}_2$ selects with $k_j$. A batched audit binds $h_i=G(\omega_i\|1)$ and the ordered OT messages to these equations or aborts.

The receiver sends $\delta_i=x_i\oplus\omega_i$. Every well-formed correction from a malicious receiver defines the effective query $x_i^{\prime\prime}=\omega_i\oplus\delta_i$. The parties compute $g_i=G(\delta_i\|0)$ and update their $\mathbb{F}_3$ shares to $a_i'=(1-2g_i)\odot a_i$ and $b_i'=(1-2g_i)\odot b_i+g_i\odot k$. Since the fixed trailing bits give $h_i\oplus g_i=G(x_i^{\prime\prime}\|1)$, coordinate-wise over $\mathbb{F}_3$,
\begin{equation*}
\begin{aligned}
a_i'+b_i'
&=(1-2g_i)\odot(h_i\odot k)+g_i\odot k\\
&=(h_i\oplus g_i)\odot k
=(G(x_i^{\prime\prime}\|1))\odot k.
\end{aligned}
\end{equation*}
The public affine update preserves the one-sided authentication locally. For an honest receiver, uniform $\omega_i$ hides $x_i$ from $\mathcal{P}_2$ in $\delta_i$.

\textbf{Committed ternary-OT choices}. The parties compute $u_{1,i}=Aa_i'$ and $u_{2,i}=Ab_i'$. Preprocessing also gives $\mathcal{P}_1$ an independent authenticated random choice $\rho_i\in\mathbb{F}_3^\phi$ bound to the same random one-out-of-three OT used for modulus conversion. Party $\mathcal{P}_1$ opens $\eta_i=u_{1,i}-\rho_i$, and the complete batch is checked. Party $\mathcal{P}_2$ rotates each sender table so that physical choice $\rho_i$ represents logical choice $\rho_i+\eta_i=u_{1,i}$. A successful check gives $v_{1,i}\oplus v_{2,i}=\mu(u_{1,i}+u_{2,i})$. The APRR24 output step sets $s_{1,i}=Bv_{1,i}$ and $s_{2,i}=Bv_{2,i}$, yielding $s_{1,i}\oplus s_{2,i}=B\mu\bigl(A((G(x_i^{\prime\prime}\|1))\odot k)\bigr)=F^{\mathsf{sso}}(k,x_i^{\prime\prime})$.
All checks finish within SSOPRF before $\mathcal{P}_2$ sends the OKVS. Fresh ternary-OT sender masks make the $v_{1,i}$ values uniform and independent across coordinates. Full row rank of $B$ gives the same property for $s_{1,i}$, including for repeated queries.

\begin{theorem}[Ordered SSOPRF security against a malicious receiver]
\label{thm:ssoprf-one-sided}
Assume that actively secure OT/VOLE generates the two one-sided authenticated correlations and that the ABHNS26-style batched checks have negligible soundness error~\cite{abbk26}. The augmented APRR24 protocol realizes the ordered functionality $\mathcal{F}_{\mathsf{SSOPRF}}$ with abort against a static malicious receiver $\mathcal{P}_1$ and a semi-honest sender $\mathcal{P}_2$. It fixes the effective ordered queries and completes all checks before the subsequent OKVS message.
\end{theorem}

\begin{proof}
Let $\mathcal{A}$ corrupt $\mathcal{P}_1$. The first correlation extractor obtains $(\omega_i,a_i)$ at every coordinate, while the batch audit binds the role-reversed OT messages to these values or aborts. On receiving $\delta_i$, the simulator fixes $x_i^{\prime\prime}=\omega_i\oplus\delta_i$. The derivation above gives $a_i'+b_i'=(G(x_i^{\prime\prime}\|1))\odot k$ before any OKVS-dependent message.

Authentication is preserved under the public update and $A$, so the second batch opening binds the ternary-OT choice to $u_{1,i}=Aa_i'$. Checked random ternary OTs give $v_{1,i}\oplus v_{2,i}=\mu(u_{1,i}+u_{2,i})$ or abort. Applying $B$ establishes $s_{1,i}\oplus s_{2,i}=F^{\mathsf{sso}}(k,x_i^{\prime\prime})$ for the complete ordered batch. An inconsistent state passes only through an authentication forgery or a cut-and-choose soundness failure.

The simulator submits $(x_1^{\prime\prime},\ldots,x_n^{\prime\prime})$ to $\mathcal{F}_{\mathsf{SSOPRF}}$ and invokes the two correlation simulators. Because fresh ternary-OT masks make $v_{1,i}$ uniform and $B$ has full row rank, it samples $v_{1,i}$ uniformly from the affine preimage of the ideal share $s_{1,i}$ and programs the sender tables. Independent correlations preserve the joint distribution for repeated or related queries under one key. OT privacy simulates the remaining receiver view, and failed checks or withheld messages map to abort. For semi-honest $\mathcal{P}_2$, $\omega_i$ and $\rho_i$ make both public corrections uniform, so the APRR24 simulation applies.
\end{proof}

\section{PEQT and SSPEQT Protocols and Security}
\label{secpeqt}

\textbf{Indexed OPRF equality}. Let \(A=(a_1,\ldots,a_n)\) and \(B=(b_1,\ldots,b_n)\) contain 128-bit comparison values. Party \(\mathcal{P}_2\) samples and sends a fresh \(\mathsf{sid}_{\mathsf{eq}}\in\{0,1\}^{128}\), then starts a fresh 128-bit instance of \(\mathcal{F}_{\mathsf{OPRF}}\) with key \(K_{\mathsf{eq}}\). For \(\mathsf{ctx}_i=\mathsf{sid}_{\mathsf{eq}}\|\operatorname{enc}(n)\|\operatorname{enc}(i)\), define \(\alpha_i=H_{\mathsf{in}}(\mathtt{IdxEqInput}\|\mathsf{ctx}_i\|a_i)\) and \(\beta_i=H_{\mathsf{in}}(\mathtt{IdxEqInput}\|\mathsf{ctx}_i\|b_i)\), where \(H_{\mathsf{in}}\) outputs 128 bits and \(i\) is the global coordinate. Party \(\mathcal{P}_1\) submits the ordered vector \((\alpha_1,\ldots,\alpha_n)\) and receives \(u_i=F^{\mathsf{eq}}_{K_{\mathsf{eq}}}(\alpha_i)\), while \(\mathcal{P}_2\) computes \(v_i=F^{\mathsf{eq}}_{K_{\mathsf{eq}}}(\beta_i)\) with the same OPRF sender state. Both parties retain the full 128-bit OPRF values when computing \(\tau_{1,i}=\mathsf{Tag}_i(u_i)\) and \(\tau_{2,i}=\mathsf{Tag}_i(v_i)\), where \(\mathsf{Tag}_i(y)=\operatorname{Trunc}_{w}(H_{\mathsf{tag}}(\mathtt{IdxEqTag}\|\mathsf{ctx}_i\|y))\).

\textbf{PEQT output}. Party \(\mathcal{P}_1\) sends the fixed-length vector \((\tau_{1,1},\ldots,\tau_{1,n})\), and \(\mathcal{P}_2\) sets \(e_i=[\tau_{1,i}=\tau_{2,i}]\). A mismatch represents \(e_i=0\) and never causes an abort. Party \(\mathcal{P}_2\) sends no result back, and the subsequent OTE processes all \(n\) slots.

\textbf{Indexed-hash SSPEQT}. For secret-shared output, \(\mathcal{P}_2\) sends only a fresh \(\mathsf{sid}_{\mathsf{eq}}\). With the same \(\mathsf{ctx}_i=\mathsf{sid}_{\mathsf{eq}}\|\operatorname{enc}(n)\|\operatorname{enc}(i)\), each party computes locally
\[
\theta_{1,i}=\operatorname{Trunc}_{w}H_{\mathsf{sh}}(\mathtt{IdxEqSh1}\|\mathsf{ctx}_i\|a_i),\qquad
\theta_{2,i}=\operatorname{Trunc}_{w}H_{\mathsf{sh}}(\mathtt{IdxEqSh1}\|\mathsf{ctx}_i\|b_i).
\]
The hash input contains the complete 128-bit comparison value. The parties use one-sided authenticated GMW following TinyOT~\cite{nnob12} to compare \(\theta_{1,i}\) and \(\theta_{2,i}\), obtaining Boolean shares \(\langle e_i\rangle_1\) and \(\langle e_i\rangle_2\). The GMW layer compares only the \(w\)-bit tags and reveals neither reconstructed result. A malicious \(\mathcal{P}_1\) may submit any authenticated tag input; a mismatch produces a canonical sharing of zero rather than an abort, and EQOTE still processes all \(n\) slots.

\begin{theorem}
Assume malicious-receiver-secure OPRF for PEQT and one-sided authenticated GMW for SSPEQT. In the random-oracle model, and in the \(\mathcal{F}_{\mathsf{OPRF}}\)-hybrid model for PEQT, the protocols realize \(\mathcal{F}_{\mathsf{PEQT}}\) and \(\mathcal{F}_{\mathsf{SSPEQT}}\), respectively, against static malicious \(\mathcal{P}_1\) and semi-honest \(\mathcal{P}_2\), with error at most \(n2^{-w}+\operatorname{poly}(n)2^{-128}+\operatorname{negl}(\kappa)\).
\end{theorem}

\begin{proof}
The indexed random-oracle and OPRF queries fix an effective PEQT input at each coordinate. For SSPEQT, authenticated GMW fixes the \(w\)-bit tag supplied by \(\mathcal{P}_1\) before producing the canonical output shares. Replacing the honest tag suppresses a match. At a nonmember coordinate, the honest party's full comparison value is hidden and its indexed hash tag is uniform from the adversary's view; producing a reconstructed \(1\) therefore requires either a 128-bit hash collision or a correct \(w\)-bit tag guess. Fresh session and coordinate encodings rule out cross-session and cross-coordinate reuse, and a union bound gives the stated error.

Party \(\mathcal{P}_1\) receives no PEQT result and only a uniform Boolean share from SSPEQT. For a semi-honest \(\mathcal{P}_2\), OPRF privacy hides the PEQT input, while the authenticated-GMW transcript in SSPEQT is simulatable from its prescribed share and does not reveal the other party's indexed hash tag.
\end{proof}


\section{Security Analysis of EMQRPMT and ESSMQRPMT}
\label{securitysecmq}

We establish sender-view privacy and nonmember soundness for EMQRPMT and ESSMQRPMT. The PSU proofs combine these properties with Proposition~\ref{binding-tuples}.

\begin{proposition}[Hidden comparison value]
\label{hidden-target}
Fix a coordinate whose effective ordered SSOPRF query satisfies \(x_i\notin Y\). When \(\mathcal{P}_1\)'s indexed equality input or authenticated equality tag is fixed, \(q_{i,2}\) is computationally indistinguishable from a uniform \(\mathsf{out2}\)-bit string conditioned on the OKVS, all sender-side decodings and SSOPRF shares, and the prior transcript. Matching the full value has probability at most \(2^{-\mathsf{out2}}+\operatorname{negl}(\kappa)\), while guessing its independent \(w\)-bit indexed tag has probability at most \(2^{-w}\).
\end{proposition}

\begin{proof}
Replace the ordered SSOPRF batch by \(\mathcal{F}_{\mathsf{SSOPRF}}\) using Theorem~\ref{thm:ssoprf-one-sided}. This fixes the effective vector before the OKVS message and gives \(s_{1,i}\oplus q_{i,2}=F^{\mathsf{sso}}(k^{\mathsf{sso}},x_i)\). After replacing \(F^{\mathsf{sso}}\) by a random function \(R\), the OKVS depends only on \(\{R(y):y\in Y\}\). Because \(x_i\notin Y\), \(R(x_i)\) remains uniform conditioned on the OKVS and all decoded values. The functionality samples \(s_{1,i}\) independently and sets \(q_{i,2}=R(x_i)\oplus s_{1,i}\), preserving uniformity conditioned on the sender shares and prior transcript. The indexed equality transcript fixes \(\mathcal{P}_1\)'s effective comparison input or authenticated tag without revealing \(q_{i,2}\). The random-function full-value probability is \(2^{-\mathsf{out2}}\); conditioned on inequality, the independent truncated random-oracle tag matches with probability \(2^{-w}\). Only negligible additional loss comes from the SSOPRF, PRF, and hash replacements.
\end{proof}

\begin{lemma}[Sender-view privacy and one-sided soundness of EMQRPMT]
\label{mqrpmtproof}
In the \((\mathcal{F}_{\mathsf{SSOPRF}},\mathcal{F}_{\mathsf{PEQT}})\)-hybrid model, a static malicious \(\mathcal{P}_1\)'s view in Figure~\ref{mqrpmt} is simulatable without \(Y\). It may suppress a member coordinate, but a nonmember coordinate equals \(1\) with probability at most \(2^{-\mathsf{out2}}+2^{-w}+\operatorname{negl}(\kappa)\). Against semi-honest \(\mathcal{P}_2\), the protocol realizes \(\mathcal{F}_{\mathsf{EMQRPMT}}\).
\end{lemma}

\begin{proof}
For a corrupted \(\mathcal{P}_1\), the simulator returns independent uniform strings as its SSOPRF shares and samples the OKVS from the key-independent distribution guaranteed by OKVS obliviousness. PRF security and OKVS obliviousness make these replacements indistinguishable from the real sender view. PEQT fixes the effective indexed inputs and gives no output to \(\mathcal{P}_1\).

If \(x_i\in Y\), OKVS correctness makes the prescribed sender comparison input equal to \(q_{i,2}\); changing it can only turn the equality result from \(1\) to \(0\). If \(x_i\notin Y\), Proposition~\ref{hidden-target} bounds the probability that the effective comparison input equals \(q_{i,2}\). Premature termination is represented by abort.

For a semi-honest \(\mathcal{P}_2\), the simulator obtains \(E\) and its SSOPRF output shares from \(\mathcal{F}_{\mathsf{EMQRPMT}}\). It forwards these shares in the simulated SSOPRF invocation, lets \(\mathcal{P}_2\) construct the OKVS honestly, and returns \(E\) from PEQT. The shares are uniform subject to reconstruction, so the simulated and real views have the same distribution.
\end{proof}

\begin{lemma}[Sender-view privacy and one-sided soundness of ESSMQRPMT]
In the \((\mathcal{F}_{\mathsf{SSOPRF}},\mathcal{F}_{\mathsf{SSPEQT}})\)-hybrid model, a static malicious \(\mathcal{P}_1\)'s view in Figure~\ref{ssmqrpmt} is simulatable without \(Y\). The canonical shares may reconstruct to \(0\) at a member coordinate, but reconstruct to \(1\) at a nonmember coordinate with probability at most \(2^{-\mathsf{out2}}+2^{-w}+\operatorname{negl}(\kappa)\). Against semi-honest \(\mathcal{P}_2\), the protocol realizes \(\mathcal{F}_{\mathsf{ESSMQRPMT}}\).
\end{lemma}

\begin{proof}
The SSOPRF and OKVS replacements are identical to those in Lemma~\ref{mqrpmtproof}. Indexed-hash SSPEQT fixes the sender's authenticated tag input and produces canonical Boolean shares of the tag comparison. Proposition~\ref{hidden-target} gives the same nonmember bound, with the additional \(2^{-w}\) tag-guessing term accounted for in Appendix~\ref{lengthset}.

The Boolean share delivered to \(\mathcal{P}_1\) is uniform, so it can be simulated without the receiver's set. For a semi-honest \(\mathcal{P}_2\), the shares returned by \(\mathcal{F}_{\mathsf{ESSMQRPMT}}\) have the same joint distribution as the real SSPEQT output. A tag mismatch produces a sharing of zero; only an authentication failure or premature termination is represented by abort.
\end{proof}


\section{Output-Length Analysis}
\label{lengthset}

We count the sender's OPRF queries, the receiver items, and the candidate plaintexts in both OTE branches.

\begin{theorem}
Let the OKVS failure probability be at most \(2^{-\lambda}\). The aggregate error used in the extraction proof is bounded by
\begin{equation*}
\begin{aligned}
\epsilon\le{}&2^{-\lambda}
+\frac{(4n)(4n-1)}{2^{\mathsf{out1}+1}}\\
&+2n\,2^{-\mathsf{out1}}+3n\,2^{-\mathsf{out2}}+n\,2^{-w}\\
&+\operatorname{poly}(n)2^{-\kappa}+\operatorname{negl}(\kappa).
\end{aligned}
\end{equation*}
The SSOPRF implementation further requires \(\mathsf{out2}\le 256\). If all security parameters scale so that every term above is negligible, then \(\epsilon\) is negligible.
\end{theorem}

\begin{proof}
At most \(4n\) inputs to \(F^\mathsf{o}\) are relevant, so their collision probability is at most \((4n)(4n-1)/2^{\mathsf{out1}+1}\). Each of at most \(2n\) plaintext candidates not queried through OPRF must predict an \(\mathsf{out1}\)-bit tag, contributing at most \(2n\,2^{-\mathsf{out1}}\).

There are at most \(2n\) transfer candidates whose SSOPRF check can require a hidden-value guess. Proposition~\ref{hidden-target} adds at most \(n\) further guesses for the comparison stage, contributing at most \(3n\,2^{-\mathsf{out2}}\). The indexed equality tags add at most \(n2^{-w}\). Authentication attempts and 128-bit hash or OPRF collisions are absorbed into \(\operatorname{poly}(n)2^{-\kappa}\), while PRF and subprotocol distinguishing advantages are absorbed into \(\operatorname{negl}(\kappa)\). Adding the OKVS failure term gives the stated bound.

The SSOPRF protocol applies a public full-row-rank matrix \(B\in\mathbb{F}_2^{\mathsf{out2}\times\phi}\) to intermediate Boolean shares, where \(\phi=256\), which requires \(\mathsf{out2}\le\phi=256\).
\end{proof}

For \(\lambda=40\), \(\kappa=128\), and \(n=2^{20}\), setting \(\mathsf{out1}=\mathsf{out2}=128\) makes the collision term smaller than \(2^{-85}\), the unqueried-tag term at most \(2^{-107}\), and the SSOPRF guessing term smaller than \(2^{-106}\). With \(w=64\), the indexed equality term is \(2^{-44}\), so the explicit statistical error is dominated by the \(2^{-40}\) OKVS term. Long-lived multi-session deployments may use \(w=80\).


\section{Security of Our PSU Protocols}
\label{proofpsusec}

Let \(\mathsf{Bad}\) collect the tag-collision, hidden-value, OKVS, and authentication failures from Appendix~\ref{lengthset}, with probability at most \(\epsilon\). We condition on \(\neg\mathsf{Bad}\).

\begin{proposition}[Union-safe binding of accepted tuples]
\label{binding-tuples}
At coordinate \(i\), let \(x_i^{\prime\prime}\) be the effective EMQRPMT query fixed by the ordered SSOPRF execution and \(s_{1,i}\) the sender's corresponding share. If \(x_i^{\prime\prime}\notin Y^\prime\), every accepted tuple \(z\|z^\prime\|z^{\prime\prime}\) satisfies \(z^\prime=x_i^{\prime\prime}\) and \(z^{\prime\prime}=s_{1,i}\). If \(x_i^{\prime\prime}\in Y^\prime\), every accepted plaintext \(z\) belongs to \(Y\).
\end{proposition}

\begin{proof}
By Theorem~\ref{thm:ssoprf-one-sided}, the coordinate-aligned key-holder share is \(s_{2,i}=F^\mathsf{sso}(k^\mathsf{sso},x_i^{\prime\prime})\oplus s_{1,i}\). The second verification equation is equivalent to
\begin{equation*}
z^{\prime\prime}
=s_{1,i}\oplus F^\mathsf{sso}(k^\mathsf{sso},x_i^{\prime\prime})
\oplus F^\mathsf{sso}(k^\mathsf{sso},z^\prime).
\end{equation*}
If \(z^\prime=x_i^{\prime\prime}\), this reduces to \(z^{\prime\prime}=s_{1,i}\). If \(x_i^{\prime\prime}\notin Y^\prime\), using a different tag requires a hidden-value guess. If \(x_i^{\prime\prime}\in Y^\prime\), a different tag can pass without such a guess only when that tag also lies in \(Y^\prime\). The first verification equation is \(z^\prime=F^\mathsf{o}(k^\mathsf{o},z)\). Hence an accepted tag in \(Y^\prime\) has \(z\in Y\) outside the OPRF collision event. Member-to-member substitutions are possible but harmless to the union.
\end{proof}

\begin{theorem}
\label{proofpsu}
Under secure PRFs and OKVS, Figure~\ref{malpsu} realizes \(\mathcal{F}_{\mathsf{PSU}}\) with abort and error at most \(\epsilon\) in the \((\mathcal{F}_{\mathsf{OPRF}},\mathcal{F}_{\mathsf{SSOPRF}},\mathcal{F}_{\mathsf{PEQT}},\mathcal{F}_{\mathsf{OTE}})\)-hybrid model against static malicious \(\mathcal{P}_1\) and semi-honest \(\mathcal{P}_2\).
\end{theorem}

\begin{proof}
\textbf{Malicious sender.}
The simulator samples the honest PRF keys, records the ordered OPRF queries, and returns their evaluations. For EMQRPMT, it records \(X^{\prime\prime}=(x_1^{\prime\prime},\ldots,x_n^{\prime\prime})\), returns independent uniform shares \(S_1=(s_{1,1},\ldots,s_{1,n})\), and samples the OKVS from its key-independent distribution. The PEQT simulator records the indexed equality queries and tag vector, and the simulator records both OTE branches \((m_{i,0},m_{i,1})\).

For each coordinate, the simulator computes \(s_{2,i}=F^\mathsf{sso}(k^\mathsf{sso},x_i^{\prime\prime})\oplus s_{1,i}\). It parses \(m_{i,0}\) as \(z\|z^\prime\|z^{\prime\prime}\) and adds \(z\) to \(X_{\mathsf{eff}}\) exactly when
\begin{equation*}
F^\mathsf{o}(k^\mathsf{o},z)=z^\prime
\quad\text{and}\quad
z^{\prime\prime}\oplus s_{2,i}=F^\mathsf{sso}(k^\mathsf{sso},z^\prime).
\end{equation*}
Malformed and rejected tuples are ignored. This extraction uses no information about \(Y\).

If \(x_i^{\prime\prime}\notin Y^\prime\), Proposition~\ref{hidden-target} gives \(e_i=0\) outside \(\mathsf{Bad}\). OTE selects \(m_{i,0}\), and the simulator applies the receiver's two checks. If \(x_i^{\prime\prime}\in Y^\prime\), either branch may be selected because the sender can suppress equality, but Proposition~\ref{binding-tuples} places every accepted plaintext from either branch in \(Y\). Any value extracted from \(m_{i,0}\) there is also in \(Y\). Thus \(Y\cup Z^*=Y\cup X_{\mathsf{eff}}\) outside \(\mathsf{Bad}\), and the simulator submits \(X_{\mathsf{eff}}\) to \(\mathcal{F}_{\mathsf{PSU}}\). Uniform SSOPRF shares, OKVS obliviousness, and the absence of sender outputs from PEQT and OTE preserve the sender view. A failed subprotocol or premature termination maps to abort.

\textbf{Semi-honest receiver.}
Let \(U=X\cup Y\) be the ideal output and \(D=U\setminus Y\). The honest sender's initial permutation makes the \(|D|\) nonmember positions uniform. The simulator chooses these positions, sets their comparison outputs to \(0\), and sets all other outputs to \(1\). It samples \(\mathcal{P}_2\)'s SSOPRF shares uniformly. At each zero position it returns one random-order element of \(D\) with its correct OPRF tag and a consistent SSOPRF share. All other OTE outputs are \(\perp\). The receiver constructs its OKVS honestly from \(Y\), and the simulated values have the same joint distribution as the concrete EMQRPMT and OTE transcript.
\end{proof}

\begin{theorem}
\label{proofpsu1}
Under secure PRFs and OKVS, Figure~\ref{malpsu1} realizes \(\mathcal{F}_{\mathsf{PSU}}\) with abort and error at most \(\epsilon\) in the \((\mathcal{F}_{\mathsf{OPRF}},\mathcal{F}_{\mathsf{SSOPRF}},\mathcal{F}_{\mathsf{SSPEQT}},\mathcal{F}_{\mathsf{EQOTE}})\)-hybrid model against static malicious \(\mathcal{P}_1\) and semi-honest \(\mathcal{P}_2\).
\end{theorem}

\begin{proof}
\textbf{Malicious sender.}
The simulator handles the outer ordered OPRF queries, SSOPRF shares, and OKVS as in Theorem~\ref{proofpsu}. It samples the fresh indexed-hash session, extracts the authenticated tag submitted at every SSPEQT coordinate, samples the canonical SSPEQT sender share \(\langle e_i\rangle_1\) uniformly, and simulates the authenticated tag comparison. If the adversary later submits \(\langle e_i\rangle_1^\prime\) to EQOTE, define \(d_i=\langle e_i\rangle_1\oplus\langle e_i\rangle_1^\prime\). The simulator knows \(d_i\) from these sender-side values but not \(Y\), the receiver share, or the actual EQOTE choice.

For each \(i\), the simulator parses branch \(m_{i,d_i}\) and adds its plaintext to \(X_{\mathsf{eff}}\) exactly when it satisfies the two receiver checks in Theorem~\ref{proofpsu}. If \(e_i\) is the canonical equality result returned in shares by SSPEQT, the actual EQOTE choice is \(c_i=\langle e_i\rangle_1^\prime\oplus\langle e_i\rangle_2=e_i\oplus d_i\).
If \(x_i^{\prime\prime}\notin Y^\prime\), then \(e_i=0\) outside \(\mathsf{Bad}\), so \(c_i=d_i\) and the simulator extracts from the selected branch. If \(x_i^{\prime\prime}\in Y^\prime\), the selected branch may differ from \(m_{i,d_i}\), but every accepted plaintext from either branch belongs to \(Y\) by Proposition~\ref{binding-tuples}. Thus \(Y\cup Z^*=Y\cup X_{\mathsf{eff}}\). The simulator submits \(X_{\mathsf{eff}}\) to \(\mathcal{F}_{\mathsf{PSU}}\). Premature termination and failed subprotocols are handled through the ideal abort.

\textbf{Semi-honest receiver.}
Let \(U=X\cup Y\) and \(D=U\setminus Y\). The simulator chooses \(|D|\) positions uniformly and defines the canonical equality vector to be \(0\) there and \(1\) elsewhere. It samples both \(\mathcal{P}_2\)'s SSOPRF shares and \(\langle E\rangle_2\) uniformly. The simulated EQOTE output contains the elements of \(D\), with valid OPRF tags and consistent SSOPRF values, at the zero positions and \(\perp\) elsewhere. This preserves the joint distribution of the receiver share, its honestly constructed OKVS, and the EQOTE output.
\end{proof}

\begin{corollary}
Instantiate the outer OPRF and the open-output PEQT OPRF, SSOPRF as in Theorem~\ref{thm:ssoprf-one-sided}, the indexed random oracle and authenticated tag comparison for SSPEQT, and OTE and EQOTE with protocols secure against malicious \(\mathcal{P}_1\) in the corresponding roles. Sequential composition makes Figures~\ref{malpsu} and~\ref{malpsu1} secure against a static malicious PSU sender \(\mathcal{P}_1\) and semi-honest receiver \(\mathcal{P}_2\), with advantage at most the subprotocol advantages plus \(\epsilon\) from Appendix~\ref{lengthset}.
\end{corollary}

\begin{theorem}
The semi-honest PSU protocol in Figure~\ref{semipsu} securely realizes \(\mathcal{F}_{\mathsf{PSU}}\) in the \((\mathcal{F}_{\mathsf{ESSMQRPMT}},\mathcal{F}_{\mathsf{EQOTE}})\)-hybrid model against semi-honest adversaries.
\end{theorem}

\begin{proof}
For a corrupted \(\mathcal{P}_1\), the simulator samples a uniform Boolean vector as \(\langle E\rangle_1\) and an independent uniform vector for its discarded SSOPRF shares. The sender receives no output from EQOTE, so this is identical to its real view.

For a corrupted \(\mathcal{P}_2\), let \(U=X\cup Y\) and \(D=U\setminus Y\). The simulator samples \(\langle E\rangle_2\) and the discarded SSOPRF shares uniformly, chooses \(|D|\) positions uniformly, places the elements of \(D\) there in random order, and fills the remaining positions with \(\perp\). Figure~\ref{semipsu} explicitly permutes the honest sender's input, so this is the exact joint distribution of the real shares and EQOTE output.
\end{proof}


\section{Round Complexity}
\label{round}

For an interactive protocol $\Pi$, let $r_{\Pi}$ denote its number of synchronous communication stages, excluding local computation. Sequential invocations add their round counts. In EMQRPMT, the OKVS payload contributes one stage between SSOPRF and PEQT, so $r_{\mathsf{EMQRPMT}}=r_{\mathsf{SSOPRF}}+1+r_{\mathsf{PEQT}}$. Likewise, $r_{\mathsf{ESSMQRPMT}}=r_{\mathsf{SSOPRF}}+1+r_{\mathsf{SSPEQT}}$.

The complete protocols therefore have
\begin{align*}
r_{\mathsf{malPSU}}
&=r_{\mathsf{OPRF}}+r_{\mathsf{SSOPRF}}+r_{\mathsf{PEQT}}+r_{\mathsf{OTE}}+1,\\
r_{\mathsf{malPSU\mbox{-}dl}}
&=r_{\mathsf{OPRF}}+r_{\mathsf{SSOPRF}}+r_{\mathsf{SSPEQT}}+r_{\mathsf{EQOTE}}+1,\\
r_{\mathsf{semiPSU}}
&=r_{\mathsf{SSOPRF}}+r_{\mathsf{SSPEQT}}+r_{\mathsf{EQOTE}}+1.
\end{align*}
The open-output PEQT adds one tag-vector message to the constant-round OPRF. SSPEQT adds one session-identifier message and a GMW tag-comparison tree of depth $\lceil\log_2 w\rceil$; it has no equality OPRF round. Hence the first protocol is constant-round, while the secret-shared variants require $\mathcal{O}(\log w)$ rounds; both counts are independent of $n$ for fixed $w$.

\section{EMQRPMT and ESSMQRPMT Performance}
\label{evamqrpmt}

Table~\ref{tab:mqrpmt-comparison} reports the isolated cost of EMQRPMT and ESSMQRPMT.

\begin{table}[htbp]
\centering
\caption{Performance of EMQRPMT and ESSMQRPMT under different network settings.}
\label{tab:mqrpmt-comparison}
%\renewcommand{\arraystretch}{1.2}

\resizebox{\columnwidth}{!}{
\begin{NiceTabular}{l c ccc c}[
  code-before = {
    \rowcolor{headerblue}{1,2}          % 前两行表头背景
    \rowcolors{3}{white}{rowgray}        % 从第三行开始斑马纹
  }
]
\toprule
% --- 第一行表头 ---
\Block{2-1}{\textcolor{white}{\textbf{Protocol}}} & \Block{2-1}{\textcolor{white}{\textbf{Input Size}}} & \multicolumn{3}{c}{\textcolor{white}{\textbf{Time (s)}}} & \Block{2-1}{\textcolor{white}{\textbf{Com (MB)}}} \\
\cmidrule(lr){3-5}

% --- 第二行表头 ---
& & \textcolor{white}{\textbf{LAN}} & \textcolor{white}{\textbf{WAN (200)}} & \textcolor{white}{\textbf{WAN (100)}} & \\
\midrule

% --- MQRPMT 组 ---
\Block{5-1}{EMQRPMT (Fig. \ref{mqrpmt})} 
& $2^{12}$ & 0.10 & 0.12 & 0.23 & 1.45 \\
& $2^{14}$ & 0.38 & 0.56 & 0.78 & 5.42 \\
& $2^{16}$ & 1.61 & 2.37 & 3.11 & 21.13 \\
& $2^{18}$ & 4.58 & 7.20 & 10.10 & 84.94 \\
& $2^{20}$ & 17.31 & 29.25 & 41.93 & 342.45 \\
\midrule

% --- SSMQRPMT 组 ---
\Block{5-1}{ESSMQRPMT (Fig. \ref{ssmqrpmt})} 
& $2^{12}$ & 0.10 & 0.18 & 0.23 & 1.45 \\
& $2^{14}$ & 0.33 & 0.55 & 0.78 & 5.42 \\
& $2^{16}$ & 1.57 & 2.30 & 3.16 & 21.12 \\
& $2^{18}$ & 4.24 & 7.11 & 10.21 & 84.90 \\
& $2^{20}$ & 16.84 & 28.84 & 41.60 & 342.32 \\
\bottomrule
\end{NiceTabular}
}
\end{table}

Both protocols scale approximately linearly and have similar measurements across the tested sizes. At $n=2^{20}$, EMQRPMT and ESSMQRPMT take $17.31$ and $16.84$ seconds in LAN, communicate $342.45$ and $342.32$ MB, and take $41.93$ and $41.60$ seconds at $100$ Mbps, respectively. This similarity agrees with Figures~\ref{malpsu} and~\ref{malpsu1}, where secret-shared equality and transfer add little to the reported total cost.

\end{document}
