# Oenology

Oenology 为 macOS 上的 CrossOver 从源码构建并安装带兼容性修复的 Wine 模块。当前支持 Apple Silicon + Rosetta 2 和 CrossOver Preview **27.0.0.41303**。

## 使用

安装 Xcode 命令行工具、Rosetta 2、Homebrew 的 `bison`、`mingw-w64`、`llvm`，以及 x86_64 版 FreeType（默认从 `/usr/local/opt/freetype` 读取，可用 `FREETYPE_ROOT` 指定）。

```sh
git clone https://github.com/0xdazidev/Oenology.git
cd Oenology
./oenology install --app "/Applications/CrossOver Preview.app" \
  --output "$HOME/CrossOver Oenology.app"
```

上面的命令会创建一个打好补丁的 App 副本。也可以在退出 CrossOver 后用 `--in-place` 替换原 App，用 `./oenology restore --app "你的 CrossOver.app 路径"` 恢复。只编译可用 `./oenology build --app "你的 CrossOver.app 路径"`。
