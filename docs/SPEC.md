# Mizar 二进制归档格式规范（MZAR v1.1）

本文档定义 **Mizar** 归档格式（扩展名 `.mzf` / `.mzb` / `.mzx`）的开放二进制布局。三种扩展名底层**完全共享同一套二进制格式规范**，仅用于直观区分打包压缩挡位。`v1.1` 在 `v1.0` 完全前向兼容的基础上新增 `EncryptionMode::MultiScope`（多密码分权限密码学隔离容器）。

---

## 1. 扩展名与三档压缩约定

| 扩展名 | 挡位枚举 | 名称 | 默认主压缩算法 | 默认分块目标 | 定位 |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **`.mzf`** | `1` | `Fast`（极速档） | LZ4（动态熵探测跳过不可压媒体） | 256 KiB | 极致吞吐，对齐/超越 Bandizip 速度 |
| **`.mzb`** | `2` | `Balanced`（均衡档，默认） | Zstd Level 6 + 动态熵探测 + 固实去重 | 512 KiB~1 MiB | 速度与体积的黄金平衡，稳压传统 ZIP |
| **`.mzx`** | `3` | `Extreme`（极限档） | LZMA2 (最高 64 MiB 固实字典) + 智能 PE/ELF BCJ | 4~64 MiB | 对齐并超越 7-Zip Ultra 体积，多核并行兼顾秒搜 |

> 所有解析器必须通过偏移 `0` 的魔数 `MZAR` 与文件头字段识别归档，**严禁依赖文件后缀名决定解码逻辑**（即便用户重命名后缀也必须正常读取）。

---

## 2. 总体物理布局

所有多字节整型均采用 **小端序（Little-Endian）** 编码；所有字符串均采用 **UTF-8** 编码，路径统一以 `/` 分隔且禁止前导 `/` 或 `..`。

```text
+=======================================================================+
| File Header (固定 96 Bytes, Offset 0)                                 |
+=======================================================================+
| Data Chunk Region (顺序存放的压缩/加密数据块，供 ChunkTable 偏移索引)   |
|   [Chunk 0 payload] [Chunk 1 payload] ... [Chunk N-1 payload]         |
+-----------------------------------------------------------------------+
| Chunk Table Section (带 36B Section Envelope，可压缩、隐身模式加密)     |
+-----------------------------------------------------------------------+
| Manifest Section (带 36B Section Envelope，路径树与文件块映射)          |
+-----------------------------------------------------------------------+
| Search Index Buckets (0..K 个独立 Bucket Section，支持按需局部加载)     |
+-----------------------------------------------------------------------+
| Search Index Directory Section (稀疏桶路由表，仅几十 KB)                |
+=======================================================================+
| Snapshot Footer (固定 96 Bytes, 位于文件末尾 EOF-96..EOF，原子提交点)   |
+=======================================================================+
```

---

## 3. 关键二进制结构定义

### 3.1 File Header（固定 96 Bytes，Offset `0..96`）

| 偏移 | 长度 | 字段名 | 类型 | 说明 |
| :---: | :---: | :--- | :--- | :--- |
| `0` | 4 | `magic` | `[u8; 4]` | 固定 ASCII `"MZAR"` |
| `4` | 2 | `version_major` | `u16` | 主版本号，当前 `1` |
| `6` | 2 | `version_minor` | `u16` | 次版本号：`0`（标准归档）或 `1`（启用 `MultiScope` 多密码分权限） |
| `8` | 1 | `tier` | `u8` | `1=Fast(.mzf)`, `2=Balanced(.mzb)`, `3=Extreme(.mzx)` |
| `9` | 1 | `encryption_mode` | `u8` | `0=None`, `1=ContentOnly`, `2=FullStealth`, `3=MultiScope` |
| `10` | 2 | `flags` | `u16` | `bit 0`: 包含免解压全文索引；其余位保留置 `0` |
| `12` | 4 | `kdf_mem_kib` | `u32` | Argon2id 内存开销（KiB），未加密时为 `0` |
| `16` | 4 | `kdf_iters` | `u32` | Argon2id 迭代次数，未加密时为 `0` |
| `20` | 4 | `kdf_parallel` | `u32` | Argon2id 并行度，未加密时为 `0` |
| `24` | 16 | `salt` | `[u8; 16]` | 每份归档独立随机 128-bit 盐值（亦用于加密 AAD 绑定） |
| `40` | 8 | `created_at` | `u64` | Unix 时间戳（秒） |
| `48` | 32 | `key_verifier` | `[u8; 32]` | 单密钥加密归档的头部认证 MAC（覆盖偏移 `0..48` 全部字段，未加密与 `MultiScope` 模式为全 `0`，`MultiScope` 的头部认证绑定于各 `KeySlot` 的 AEAD AAD） |
| `80` | 4 | `header_crc32` | `u32` | 对偏移 `0..80` 计算的 CRC32 校验和 |
| `84` | 12 | `reserved` | `[u8; 12]` | 保留位，必须置 `0` |

### 3.2 Section Envelope（固定 36 Bytes，用于元数据与索引分段）

| 偏移 | 长度 | 字段名 | 类型 | 说明 |
| :---: | :---: | :--- | :--- | :--- |
| `0` | 1 | `section_type` | `u8` | `1=ChunkTable`, `2=Manifest`, `3=IndexDir`, `4=IndexBucket`, `5=KeyRing` |
| `1` | 1 | `codec` | `u8` | `0=Store`, `1=LZ4`, `2=Zstd`, `3=LZMA2` |
| `2` | 1 | `encrypted` | `u8` | `0=明文`, `1=XChaCha20-Poly1305 加密` |
| `3` | 1 | `reserved` | `u8` | 保留置 `0` |
| `4` | 4 | `section_index` | `u32` | 桶索引号（非桶段为 `0`），参与加密 AAD 绑定 |
| `8` | 4 | `raw_len` | `u32` | 解压前原始明文字节数 |
| `12` | 24 | `nonce` | `[u8; 24]` | 加密时的独立随机 192-bit Nonce（未加密全 `0`） |
| `36` | `N` | `payload` | `[u8]` | 压缩（并可选 AEAD 加密含 16B Tag）后的字节流 |

### 3.3 Snapshot Footer（固定 96 Bytes，位于 `EOF - 96 .. EOF`）

| 偏移 | 长度 | 字段名 | 类型 | 说明 |
| :---: | :---: | :--- | :--- | :--- |
| `0` | 8 | `chunk_table_offset` | `u64` | ChunkTable 段文件偏移 |
| `8` | 8 | `chunk_table_len` | `u64` | ChunkTable 段总字节数（含 Envelope） |
| `16` | 8 | `manifest_offset` | `u64` | Manifest 段文件偏移 |
| `24` | 8 | `manifest_len` | `u64` | Manifest 段总字节数 |
| `32` | 8 | `index_dir_offset` | `u64` | IndexDir 段偏移（无索引为 `0`） |
| `40` | 8 | `index_dir_len` | `u64` | IndexDir 段总字节数（无索引为 `0`） |
| `48` | 8 | `prev_footer_offset` | `u64` | 上一历史快照 Footer 偏移（首个快照为 `0`，用于尾部增量追加与版本 Diff） |
| `56` | 32 | `root_hash` | `[u8; 32]` | 完整性根校验：未加密时为无密钥 BLAKE3-256；单密钥加密下为 `verify_key` 计算的 Keyed BLAKE3 MAC；`MultiScope` 模式下 `manifest_offset/len` 指向 `KeyRing` 段，且 `root_hash` 覆盖 Header + KeyRing 密文以防篡改 |
| `88` | 4 | `footer_crc32` | `u32` | 对 Footer 偏移 `0..88` 计算的 CRC32 |
| `92` | 4 | `eof_magic` | `[u8; 4]` | 固定 ASCII `"MZND"` |

### 3.4 MultiScope 多密码分权限隔离结构（`MZAR v1.1`，`encryption_mode = 3`）

在 `MultiScope` 模式下，归档按“有权访问的钥匙集合位图（64-bit bitmask，支持 1 把管理员主密码 + 最多 63 把分域钥匙）”自动划分出若干**密码学完全隔离的权限分舱（Compartment）**：

1. **独立随机分舱密钥**：每个分舱生成独立 256-bit 真随机密钥 `compartment_key`，并派生独立的 `verify_key / chunk_key / meta_key`。不同权限分舱绝不共享固实压缩块、绝不共享 FastCDC 去重表、也绝不共享全文倒排索引，同时被多把钥匙共享的目录（如 `公共/`）归入对应交集分舱，仅存储一次零冗余。
2. **`KeyRing` 密钥环（`SectionType = 5`）**：包含若干固定结构的 `KeySlot { slot_id, nonce[24], wrapped_grant }`。解锁时仅对用户输入口令执行**一次** Argon2id 派生 `SlotWrapKey`，遍历尝试 XChaCha20-Poly1305 解包（AAD 严格绑定 `(header_prefix[0..48], "mizar-v1.1-slot", slot_id)`）。
3. **零元数据泄漏与 0.1 秒钥匙环热管理**：角色标签（`label`）、授权范围（`scopes`）以及该钥匙被授予的分舱列表（`CompartmentGrant { compartment_id, compartment_key, chunk_table_offset/len, manifest_offset/len, index_dir_offset/len, root_mac }`）全部密封在 `wrapped_grant` 密文中。持有分域钥匙的用户无法知晓归档内其他未授权目录的存在、文件名、数量乃至其他角色名称。管理员主槽位（`is_master = true`）的 `KeyGrant` 密文尾部可选附带 `slot_directory`（各非主槽位的元数据摘要，前向兼容旧版解析器），支持在不重写任何数据块的前提下 **0.1 秒热更新钥匙环**（改密、新增分舱对齐钥匙、重置遗忘密码，以及撤销槽位并对尾部旧字节执行物理清零擦除）。

### 3.5 智能分卷约定（`.part001.<ext>`，兼容 `.001`）

Mizar 支持将任意合法的单一 `MZAR` 字节流按指定单卷字节上限切分为连续物理分卷。默认命名规则将专属后缀保留在末尾：`<stem>.part001.<mzf|mzb|mzx>`、`<stem>.part002.<mzf|mzb|mzx>`、…（超过 999 卷自动扩展位数），确保每一卷均直接继承 Mizar 的挡位文件图标与双击关联，避免与传统 `.001` 冲突；读取与合卷器同时向下兼容 `<archive>.001` 命名。由于 `MZAR` 索引与数据块全部采用相对逻辑偏移定位，读取器通过 `SplitVolumeArchiveReader` 将连续分卷虚拟拼接为逻辑随机读写流，实现**免合并直接浏览、免解压全文检索、单文件提取、完整性校验与虚拟盘挂载**。

---

## 4. 密码学与核心安全规范

1. **口令派生（抗暴力破解）**：使用 **Argon2id**，默认 `Standard` 档为 `64 MiB / 3 iters / 4 lanes`；高密级 `--kdf-high` 为 `256 MiB / 4 iters / 4 lanes`。
2. **密钥域分离（Domain Separation）**：由 32 字节 `master_key` 通过 `BLAKE3 derive_key` 派生三把独立子密钥：
   * `verify_key`：计算 Header `0..48` 的认证标签 `key_verifier`，以及加密模式下 `SnapshotFooter.root_hash` 的带密钥 BLAKE3 MAC（防止任何未授权篡改文件名、加密模式、元数据段或历史链指针）；
   * `chunk_key`：加密每个 Data Chunk；
   * `meta_key`：在 `ContentOnly` 与 `FullStealth` 加密模式下**始终强制加密** `IndexDir` 与全部 `IndexBucket`（防止从全文倒排索引的 n-gram 泄漏正文信息）；在 `FullStealth` 模式下进一步强制加密 `ChunkTable` 与 `Manifest`（解析器严禁接受任何应加密段出现 `encrypted = 0` 的明文降级注入）。
3. **认证加密与防调包（AEAD + AAD）**：
   * 加密算法采用 **XChaCha20-Poly1305**（192-bit 随机 Nonce，无碰撞风险）；
   * 每个数据块的 AAD 严格绑定 `(salt, "chunk", chunk_id, codec, raw_len)`，彻底杜绝跨归档移植或块调换攻击。
4. **五道解压与运行时防线**：
   * 严格路径净化，拒绝 `..`、绝对路径、驱动器盘符、NUL/控制字符、Windows 非法字符（`< > " | ? *`）、保留设备名及目标目录内符号链接/目录联接逃逸（防 Zip Slip）；
   * 打开时强制校验全部 `FileExtent` 边界与 `entry.size == sum(ext.len)` 不变量，限制 LZMA2 解码器字典内存上限（128 MiB）、单块最大解压体积（64 MiB）、总解压上限与异常膨胀倍率（防 Zip Bomb 与 OOM）；
   * 解压与校验采用 256 MiB 窗口化多核解码，兼顾全核性能与有界内存占用；每个块与文件均校验 BLAKE3-256 与 AEAD Tag，校验失败自动清理损坏目标文件；
   * 内存敏感密钥与密码全程使用 `ZeroizeOnDrop` / `Zeroizing` 自动清零，加密包全文检索与前缀预览全程仅在内存中按需解密，硬盘零明文残留。
