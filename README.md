# Oenology

Oenology 为 macOS 上的 CrossOver 从源码构建并安装带兼容性修复的 Wine 模块。当前支持 Apple Silicon + Rosetta 2 和 CrossOver Preview **27.0.0.41428**（20261211，Wine 11.23）。

项目重点面向 ACE 反作弊系列游戏的通用兼容性修复，以《三角洲行动》等强反作弊代表稳定运行为目标基准。

## 当前进度

- **已验证可运行**：《鸣潮》（Wuthering Waves）、《白银之城》（Silver Palace，含外接磁盘安装与热更新）。
- **《三角洲行动》（Delta Force）启动器与外接盘兼容（已完成）**：
  - `ntdll`：修复声明 `DYNAMIC_BASE` 但 `BASERELOC` 指向无实体后备节（如 NSIS `.ndata`）的 PE 镜像重定位崩溃。
  - `ntdll`：串行化同步命名管道上并发的 `FSCTL_PIPE_LISTEN` 与读写请求，修复 `TinyDL` / `WeGameMiniLoader` 卡在“正在初始化 0%”。
  - `winemac.drv`：通过 `CAContextSwapChain` 与 `CALayerHost` 实现跨进程子窗口 Metal SwapChain 及其位置、尺寸与显隐同步，修复嵌入式浏览器主界面 `SwapChain11` 报错 `0x80004005` 导致的灰屏。
  - `mountmgr.sys`：为 macOS 可浏览的外接固定磁盘（`DADeviceInternal=NO`）自动分配 `DRIVE_FIXED` 盘符、保留卷标并复用已有挂载点盘符，解决 32/64 位启动器外接 SSD 剩余空间误判。
- **下一步**：游戏本体下载完成后的实际进游戏与 ACE 反作弊运行时兼容（含 Rosetta 2 下 32 位 Heaven's Gate 切换等排查）。

## 使用

安装 Xcode 命令行工具、Rosetta 2、Homebrew 的 `bison`、`mingw-w64`、`llvm`，以及 x86_64 版 FreeType（默认从 `/usr/local/opt/freetype` 读取，可用 `FREETYPE_ROOT` 指定）。

```sh
git clone https://github.com/0xdazidev/Oenology.git
cd Oenology
./oenology install --app "/Applications/CrossOver Preview.app" \
  --output "$HOME/CrossOver Oenology.app"
```

上面的命令会创建一个打好补丁的 App 副本。也可以在退出 CrossOver 后用 `--in-place` 替换原 App，用 `./oenology restore --app "你的 CrossOver.app 路径"` 恢复。只编译可用 `./oenology build --app "你的 CrossOver.app 路径"`。

## 贡献与问题反馈

如果你有让某款游戏正常运行的修复，代码补丁、启动技巧和有效的设置都欢迎分享。 [提交 PR](https://github.com/0xdazidev/Oenology/compare)

如果遇到无法启动或游玩的游戏，欢迎反馈。请附上以下信息，方便复现。 [提交 Issue](https://github.com/0xdazidev/Oenology/issues/new)

- 游戏名称和版本
- macOS 版本和 CrossOver 版本
- 运行方式，例如使用的启动器和图形后端（D3DMetal 或 DXVK）
- 复现步骤、遇到的问题和具体报错
- 相关的 CrossOver 日志或崩溃报告
