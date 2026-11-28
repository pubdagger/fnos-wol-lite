# 极简唤醒 (wol-lite)

飞牛 fnOS 应用中心的轻量 Wake-on-LAN 插件。为替代「WOL 网络开机」而重写：**零周期局域网扫描**，**服务只监听 127.0.0.1**，API 无裸奔风险。

## 为什么重写

原版「WOL 网络开机」实测：每 20 秒对主机所在网段做一轮 UDP:9 全网扫描（约 1000 包/轮，且不受其设置项控制），Go 后端监听 `*:端口` 全接口、API 无鉴权——局域网内任何设备可直连读设备清单、发唤醒/关机指令。

wol-lite 的做法：

- 在线状态由**后台每 10 秒探测清单内主机**判定（TCP 连接探测 + 读 `/proc/net/arp`），只碰你自己填的那几台设备，不扫网段；空闲时后台线程只休眠
- 不依赖 ARP 缓存判在线：Linux 对失效邻居条目会报成 REACHABLE，关机后灯会一直亮着（v1.2 的 bug），v1.3 起改用 TCP 探测
- 魔法包只在点"唤醒"时发送（`FF×6 + MAC×16`，`255.255.255.255` 的 9/7 端口）；
- Python 标准库服务绑定 `127.0.0.1`，外网/局域网其他机器无法直连 API；页面走飞牛门户登录态的 CGI 通道（`/cgi/ThirdParty/wol-lite/…`）。

## 功能

- 设备卡片列表、一键唤醒、10 秒刷新状态（只探测清单内主机，不扫网段）
- 唤醒/关机后自动追踪：点击后自动跟随状态变化，最多 5 分钟；页面切回前台会立即校准
- 远程关机（Linux）：卡片"关机"按钮经 SSH 执行 poweroff 链；不探测操作系统，非 Linux 主机点了也不会正常关机
- 界面添加 / 编辑 / 删除主机：名称、IP（选填）、MAC；MAC 支持 `AA:BB:CC:DD:EE:FF`、`aa-bb-cc-dd-ee-ff`、`aabb.ccdd.eeff`、12 位连写，自动规范化
- 设备清单存 NAS 数据目录，**仓库内不含任何主机信息**

## 安装 / 升级

下载 Releases 中的 `.fpk` → fnOS「应用中心 → 手动安装」。全新安装时清单为空，在界面添加主机即可。

设备数据在 `/vol{N}/@appdata/wol-lite/devices.json`；**卸载会随应用中心删除数据目录**，需要保留请先备份此文件。升级不丢数据。

## 自行构建

1. 下载 [fnpack](https://developer.fnnas.com/docs/cli/fnpack/)（Linux/Windows/macOS 均有）
2. 仓库根目录执行 `fnpack build --nosign` → 产出 `wol-lite.fpk`
   - `--nosign` 为免签调试包，个人 fnOS 手动安装实测可用；
   - 正式签名：在 [飞牛开发者平台](https://developer.fnnas.com) 注册、后台生成 CSR 下载证书后 `fnpack cert import -key developer.key -crt developer.crt`，再直接 `fnpack build`。
3. `platform` 字段只接受 `x86 | arm | loongarch | risc-v | all`

## SSH 关机说明

- 执行链：`systemctl poweroff → sudo -n systemctl poweroff → sudo -S systemctl poweroff → poweroff → sudo -n poweroff → sudo -S poweroff`，第一条成功即止；只发这一条命令，不探测操作系统
- 认证：界面填 SSH 密码即可。密码只存 NAS 上的 `devices.json`，API 只回 `ssh_pass_set` 布尔值——**密码只进不出**；服务与反代都在 127.0.0.1，密码不出这台机器。密码留空则尝试 SSH 密钥（BatchMode）
- **不需要 root 密码、也不需要开 root 登录**：sudo 要密码的场景，插件把 SSH 登录密码经 stdin 管道喂给 `sudo -S`（不落命令行，`ps` 看不到；前提是 sudo 密码与 SSH 密码相同，绝大多数家用机如此）。若走密钥登录（无密码），给非 root 配 sudoers：`youruser ALL=(ALL) NOPASSWD: /usr/bin/systemctl poweroff`（路径以 `which systemctl` 为准）
- 首次连接按 `StrictHostKeyChecking=accept-new`（TOFU）自动记录主机密钥，存于 `@appdata/wol-lite/known_hosts`；主机重装导致密钥变化时需删掉对应行
- SSH 退出码 255 且无认证/主机密钥/连接类报错时视为成功——会话常被关机本身掐断

## 唤醒失败常见排查

- BIOS/UEFI：开启 Wake on LAN / Power On by PCI-E / Soft LAN；部分主板需关闭 ErP 节能
- 系统：Windows 网卡电源管理勾选"允许此设备唤醒计算机"；Linux `ethtool -s eth0 wol:g` 并写入开机脚本
- 跨 VLAN/网段唤醒：`255.255.255.255` 有限定向广播问题，需在路由器/网关做转发器（如 OpenWrt 上 `wakeonlan` 指定子网定向广播）
- 魔法包已发出 ≠ 一定开机：fnOS 无法确认网卡是否真的上电，页面提示仅代表"已发送"

## 文件结构

```
manifest              包元信息（service_port 默认 58101）
app/web.py            后端：ThreadingHTTPServer(127.0.0.1)，零第三方依赖
app/ui/index.cgi      门户 CGI 反代（同老版插件模式）
app/ui/index.html     单页界面
app/ui/config         桌面入口定义
cmd/main              start/stop/status 生命周期（照社区惯例）
config/, wizard/      fnpack 必需件
tools/icon_gen.py     图标生成脚本（可选，Pillow）
```

## 许可

[MIT](LICENSE)
