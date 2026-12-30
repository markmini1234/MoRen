# 知识包（Knowledge Packs）

MoRen 的代码通过 Git 发布，指纹库、Payload、Playbook、漏洞情报等大数据集通过**知识包**单独分发。
用户不需要克隆几十 GB 的数据库，只需在 WebUI「数据与环境」页面或命令行安装/更新知识包。

## 包里有什么

一个知识包是一个 gzip 压缩的 JSONL 文件（`*.jsonl.gz`），每行是一条知识记录，自带真实 `kind`：

```json
{
  "kind": "fingerprint",
  "external_id": "zhishiku:legacy:135879",
  "title": "Nginx 指纹规则",
  "status": "active",
  "version": "1.0.0",
  "payload": {"...": "..."},
  "_source": {"name": "fingerprinthub", "url": "https://...", "trust_level": 3}
}
```

清单 `index.json` 描述每个包的 `id / version / file / url / sha256 / size / item_count` 等信息。
`kind` 可以是 `fingerprint`、`payload`、`playbook`、`vulnerability`、`rule`、`cwe`、`validator`，
或者混合包 `mixed`（每条记录仍带自己的真实 `kind`）。

## 导出知识包

在已有完整数据的机器上执行：

```bash
# 默认导出：核心知识包（非指纹）+ 全量指纹包
python3 scripts/build_knowledge_packs.py \
  --output /path/to/dist/packs \
  --version 2026.12.30

# 只导出指定类型
python3 scripts/build_knowledge_packs.py \
  --kinds payload,playbook --output /tmp/packs

# 只导出指定来源
python3 scripts/build_knowledge_packs.py \
  --sources "OWASP WSTG,ExploitDB" --output /tmp/packs

# 发布到 GitHub Release 后，把下载基地址写入清单
python3 scripts/build_knowledge_packs.py \
  --output /path/to/dist/packs \
  --base-url https://github.com/<owner>/<repo>/releases/download/knowledge-packs-v1
```

导出目录会生成 `index.json` 和 `*.jsonl.gz`。全量指纹包约 27 MB（压缩后）。
指纹条目继承上游来源（fingerprinthub / wappalyzer / fofa 等）各自许可，**公开再分发前请核对许可证**。

## 在 WebUI 安装

打开左侧「资源 → 数据与环境」：

1. 在「知识包清单地址」填入 `index.json` 的 URL（或本机目录路径 / `file://` 地址）；
2. 保存后会列出可下载/可更新的知识包；
3. 点击「下载安装」或「更新」，页面会显示下载与导入进度。

导入是幂等的：按 `(kind, external_id, version)` 判断已存在且内容一致则跳过，内容变化则更新；
不会删除用户手工上传的条目。指纹包导入后会自动生成可执行匹配器。

## 命令行安装

```bash
# 列出远端知识包与安装状态
./scripts/install-knowledge-packs.sh --manifest-url <index.json URL> --list

# 安装全部并保存默认清单地址
./scripts/install-knowledge-packs.sh --manifest-url <index.json URL> --all --save

# 从本地导出目录离线安装
./scripts/install-knowledge-packs.sh --local-dir /path/to/packs --all

# 只安装指定包
./scripts/install-knowledge-packs.sh --local-dir /path/to/packs --pack fingerprint-pack
```

也可用环境变量 `AIPENTEST_KNOWLEDGE_PACK_URL` 固定清单地址（优先级高于界面保存的地址）。

## 安装环境能力

研究沙箱与安全工具链同样按需安装，不随 Git 分发：

```bash
# 安全工具链（Nuclei / Semgrep / ZAP / Nmap 等固定版本）
./scripts/install-toolchain.sh --all

# Docker 离线研究沙箱镜像
./scripts/fetch-sandbox-vendor.sh
docker build -t aipentest/sandbox:payload docker/sandbox
```

`fetch-sandbox-vendor.sh` 会下载并校验 ysoserial、ysoserial.net 与 phpggc（这些第三方归档不随 Git 分发）。
「数据与环境」页面会检测并展示沙箱镜像、工具链与知识包安装状态。

## 不需要随 Git 分发的运行产物

`data/backups`、`data/toolchain`、`data/traffic`、`data/workspaces`、`data/knowledge_raw` 以及主数据库
`data/aipentest.db` 都是运行产物，已在 `.gitignore` 中排除，不会提交到 GitHub。
用户通过 `git clone` 得到代码与接口，再通过知识包 / 工具链脚本获取数据与能力。
