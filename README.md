# 小米 BE6500（RN02）SSH 开启工具

面向 **小米路由器 BE6500（硬件 RN02）/ MiWiFi 稳定版 1.0.64** 的 SSH 开启工具：
不降级、不拆机、不刷固件，用后台接口的命令注入拿到 root，并可选安装重启后自启的软固化。

```text
适用：Xiaomi路由器BE6500（RN02） / 1.0.64
入口：192.168.31.1（默认网关，自动检测）
依赖：Python 3.8+，仅标准库
```

> ⚠️ **仅限你本人拥有或已获明确授权的设备。**
> 开启 SSH 会失去官方保修；操作不当有变砖风险；未经授权访问他人设备可能违法。
> 注入会让后台短暂卡顿、`parentalctl` 重新提交，可能断网几秒，建议在维护时段操作。

---

## 为什么不用网传的“四行 curl”

在 1.0.64 上，旧入口已经全部失效（社区实测）：

| 接口 | 结果 |
|---|---|
| `start_binding` | `code:1523`，已修补 |
| `set_macfilter_rules` / `set_mac_filter` / `arn_switch` | 返回 `code:0`，但命令**根本没执行** |
| `set_config_iotdev` | `code:1523` |

`{"code":0}` 只代表 HTTP 处理完了，**不代表命令执行成功**——这是最大的坑。

本工具用的是 2026 年公开的第二条链：

```text
POST /cgi-bin/luci/;stok=<TOKEN>/api/device_security/local_access/set_global_enable
     mac=<载荷>&enable=1
```

- 控制器取参数时不带参数名，绕过了 `hackCheck` / `macaddr` 校验；
- `mac` 会被整体 `upper()`，所以载荷里不能出现有功能意义的小写字母；
- 载荷用 `$PATH` 定位 `/usr/bin/curl`，让路由器**从本机 HTTP 服务取回一段 stage 脚本**，
  再通过 `. /proc/self/fd/0` 执行——stage 里就可以写正常的命令了。

这条链的适用固件分支（静态普查 60 份官方 ROM，12 份命中）包括
**RN02 / 1.0.64（BE6500）**，也是社区完整实机验证过的组合。

---

## 快速开始

```bash
cd be6500-ssh

# 1) 先做只读检测（不登录、不改任何东西）
python3 be6500_ssh.py --check

# 2) 一键开启（默认同时安装开机自启）
python3 be6500_ssh.py
```

运行时：

1. 自动读取默认网关、型号、固件版本和 SN（`init_info` 无需登录）；
2. 提示输入**路由器后台管理密码**，用它换一个临时 `stok`
   （只在内存中计算登录哈希，不写盘；也可以改用 `--stok`）；
3. 在本机启动临时 HTTP 服务（只接受路由器 IP + 随机 token），
   让路由器取回 stage 并执行；
4. 设置 root 密码、启动 dropbear、安装 `/data/auto_ssh` 开机自启；
5. 等待 stage 回连或 22 端口 banner，成功后打印登录命令。

> **macOS 第一次运行如果弹出“是否允许 Python 接受传入连接”，必须点“允许”**，
> 否则路由器取不到 stage（SSH 可能仍然开启，但工具无法确认）。

成功后大致输出：

```text
SSH 登录信息
  用户：root
  密码：<工具算出的 8 位密码>
  命令：ssh -o HostKeyAlgorithms=+ssh-rsa root@192.168.31.1
```

### 不想输入后台密码：用 STOK

浏览器登录 `http://192.168.31.1`，地址栏会变成：

```text
http://192.168.31.1/cgi-bin/luci/;stok=1a2b3c4d5e6f.../web/home
```

复制 `stok=` 到下一个 `/` 之间的 32 位字符，然后：

```bash
python3 be6500_ssh.py --stok 1a2b3c4d5e6f...
```

STOK 会随重新登录/超时失效；拿到后尽快用，别先退出登录。

> 命令行里直接写 `--password '...'` 会留在 shell 历史中；建议直接运行、
> 让工具用隐藏输入读取密码，或改用 `--stok`。

---

## 它到底改了什么

stage 脚本以 **root** 执行，内容等价于：

```sh
nvram set ssh_en=1
nvram commit
printf '%s\n%s\n' '<密码>' '<密码>' | passwd root
# 修复固件自带的 0 字节 host key
[ -s /etc/dropbear/dropbear_rsa_host_key ] || dropbearkey -t rsa -f ...
# 绕过 release 通道的启动门，拉起 dropbear
sed -i 's/channel=.*/channel="debug"/g' /etc/init.d/dropbear
/etc/init.d/dropbear enable
/etc/init.d/dropbear restart
```

默认还会安装软固化（`--no-persist` 可跳过）：

```text
/data/auto_ssh/keys/                  # host key 备份（只拷非空文件）
/data/auto_ssh/auto_ssh.sh            # 开机恢复 host key / channel / dropbear
/etc/config/firewall 的 auto_ssh include  # 由 fw3 在开机时执行
```

为什么需要固化：MiWiFi 的 `/etc` 是 **ramfs**，重启后 dropbear 的 init 脚本、
rc.d 链接、host key、`/etc/shadow` 都会消失；`/data` 是 ubifs，且 `uci commit`
会镜像到 `/data/etc/config`，所以一个 firewall include 就足够。

**不会**修改 `telnet_en` / `uart_en` / `boot_wait`，也不写 `bdata` / 分区表。

---

## root 密码

默认按小米出厂算法从 SN 计算：

```text
md5(SN + "6d2df50a-250f-4a30-a5e6-d44fb0960aa0")[:8]   # SN 含 "/"
md5(SN + "A2E371B0-B34B-48A5-8C40-A7133F3B5D88")[:8]   # 旧式 SN
```

工具会从 `init_info` 自动读取 SN 并算出密码，stage 再用 `passwd root`
把这个值写入，避免某些固件默认密码不一致。

也可以指定：

```bash
python3 be6500_ssh.py --ssh-password 'MyStr0ngPass'
```

登录后建议立刻改掉：

```bash
ssh -o HostKeyAlgorithms=+ssh-rsa root@192.168.31.1
passwd root
```

`-o HostKeyAlgorithms=+ssh-rsa` 必须加：设备上的 dropbear 只支持老式 `ssh-rsa`，
OpenSSH 8.8+ 默认禁用它，报 `no matching host key type` 是客户端问题，不是服务没开。

---

## 常用参数

| 参数 | 说明 |
|---|---|
| `--check` | 只读检测：型号、固件、SN、22 端口、STOK |
| `--password '...'` | 后台管理密码（不填会交互式询问，不回显） |
| `--stok ...` | 直接使用已有会话，跳过登录 |
| `--ssh-password ...` | 自定义 root 密码（默认按 SN 计算） |
| `--no-persist` | 不安装开机自启，仅本次有效 |
| `--force` | 22 已开时仍重新执行（用于补装固化） |
| `--revert` | 卸载开机自启（保留当前 SSH 会话） |
| `--dry-run` | 只打印 mac 载荷、URL 编码和 stage，不发送 |
| `--lhost IP` | 指定本机局域网 IP（多网卡/有 VPN 时用） |
| `--wait N` | 等待回连/SSH 的秒数（默认 30） |
| `--no-verify` | 不检查 22 端口，只以 stage 回连为准 |
| `--yes` | 跳过确认 |

示例：

```bash
# 只打印不执行，先审一遍要发什么
python3 be6500_ssh.py --dry-run --ssh-password 'MyStr0ngPass'

# 不装固化
python3 be6500_ssh.py --no-persist

# 已开 SSH，补装开机自启
python3 be6500_ssh.py --force --stok ...

# 卸载固化
python3 be6500_ssh.py --revert
```

---

## 重启之后

- 默认安装固化：普通重启/断电后 SSH 会自动恢复（`auto_ssh.sh` 会等 5 秒再拉起 dropbear）。
- 官方固件升级、恢复出厂、mesh 重置会清掉 `/data` 和 nvram，需要重新执行。
- 不要用 `--revert` 来“关 SSH”：它只卸载固化，当前 dropbear 还在跑；
  真正关闭需要重启（`channel` 回到 `release`，init 不会启动）或手动停 dropbear。

---

## 排障

| 现象 | 原因 / 处理 |
|---|---|
| 一直“未回连”，22 也没开 | 本机防火墙拦了入站（macOS 允许 Python）；或 `--lhost` 猜错网卡。先 `curl http://<本机IP>:<端口>/S/...` 自测不通就查防火墙 |
| `code:0` 但什么都没发生 | 该接口在部分固件/版本上被修补，或载荷被网关改写；确认是 RN02 / 1.0.64 |
| `STOK 无效或已过期` | 重新登录后台拿新 stok；`--stok` 不要带多余字符 |
| 后台登录失败 / 提示多次错误 | 后台会临时禁止尝试；等几分钟，改用 `--stok` |
| 后台 502 / 一直转圈 | 注入触发了 `parentalctl` 重建，等 1 分钟；不要连续猛点 |
| `no matching host key type` | 加 `-o HostKeyAlgorithms=+ssh-rsa` |
| 登录密码不对 | 先试 `--password-only` 打印的 8 位；再试备用盐（工具会提示）；或登录后 `passwd root` |
| 重启后 SSH 没了 | 固化没装上或 `/data` 被清；重跑（`--force`），看 stage 日志里的 `CHECK_PERSIST` |

查看工具实际会发什么：

```bash
python3 be6500_ssh.py --dry-run
```

---

## 安全建议

1. 登录后立刻 `passwd root` 改成强密码（8 位出厂密码强度很低）。
2. 不要在公网/端口映射里暴露 22；只在 LAN 使用。
3. 不需要 SSH 时执行 `--revert` 并重启，让 dropbear 不再自启。
4. 本工具的 stage 通过局域网 HTTP 明文传输（含 root 密码），
   服务只监听本次运行、只接受路由器 IP + 随机 token，用完立即关闭；
   但仍建议在可信网络里操作。

---

## 开发与测试

```bash
python3 -m unittest discover -s tests -v
```

测试覆盖：密码算法、登录哈希、载荷形状/URL 编码、stage shell 语法、
stage 服务（token/IP 校验、回连日志），以及一个端到端 mock：
模拟路由器取 stage、回传日志，验证 CLI 的完整流程。

---

## 验证边界

- 本工具在默认网关（RN02 / 1.0.64）上完成了**只读检测**：
  自动识别型号、固件、SN，确认 22 端口未开，并算出 root 密码。
- 注入接口、载荷格式、stage 与固化流程来自 RN02 / 1.0.64 的公开实机验证记录；
  本仓库用 mock 路由器对“取 stage → 回传日志 → CLI 判定”做了端到端测试。
- 真正的注入需要你的后台授权（密码或 stok），因此没有在真机上替你执行。

---

## 参考与致谢

- 恩山论坛教程：**[【教程】小米 BE6500（RN02）1.0.64 不降级、不拆机开启 SSH / root](https://www.right.com.cn/forum/forum.php?mod=viewthread&tid=8499691)**（`wmcn`）
- 注入点静态普查与原理：[leafnsand/xiaomi-rp01-root](https://github.com/leafnsand/xiaomi-rp01-root)
- 一键脚本与软固化方案：[kortin99/miwifi-ssh-unlock](https://github.com/kortin99/miwifi-ssh-unlock)（MIT）
- BE6500 实机记录：[Soraray/BE6500-SSH-Tutorial](https://github.com/Soraray/BE6500-SSH-Tutorial)
- 早期 `set_macfilter_rules` 方案：[kci-lnk/XiaoMi-BE6500-SSH](https://github.com/kci-lnk/XiaoMi-BE6500-SSH)（在 1.0.64 上已失效）

本工具是独立实现，协议细节与 stage/固化思路参考了上述公开资料；
kortin99 的 MIT 许可声明见 [NOTICE](NOTICE)。


## 科学上网配置
登录路由器ssh执行，详细参考[视频教程](https://youtu.be/iZNAhoIsJJ4)后半段视频内容，安装后根据提示配置即可

Clash安装源：
```bash
export url='https://fastly.jsdelivr.net/gh/juewuy/ShellCrash@master' && sh -c "$(curl -kfsSl $url/install.sh)" && source /etc/profile &> /dev/null
```
备用安装源：
```bash
export url='https://gh.jwsc.eu.org/master' && sh -c "$(curl -kfsSl $url/install.sh)" && source /etc/profile &> /dev/null
```
Clash管理地址： http://192.168.31.1:9999/ui/ (如果打不开请按Ctrl+F5 刷新)

## 许可

MIT，见 [LICENSE](LICENSE)。
