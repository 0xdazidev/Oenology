# Oenology

Oenology 为 macOS 上的 CrossOver 从源码构建并安装带兼容性修复的 Wine 模块。当前支持 Apple Silicon + Rosetta 2 和 CrossOver Preview **27.0.0.41428**（20261211，Wine 11.23）。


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
