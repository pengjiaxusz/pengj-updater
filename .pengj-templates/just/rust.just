# .pengj-templates/just/rust.just — Rust 单 crate 常用任务（rust 层托管，模板更新整页覆盖）
# 由 justfile 主入口按层条件 import；项目若有自己的编排，请在 manifest 里设
# options["just_recipes"] = "none"，把这些配方留给项目专属区。


# 构建
build *ARGS:
    cargo build {{ARGS}}

# 检查（clippy 全开）
check *ARGS:
    cargo clippy --all-targets --all-features -- -D warnings {{ARGS}}

# 测试（cargo-nextest）
test *ARGS:
    cargo nextest run --all-features {{ARGS}}

# 文档测试（仅用于 doctest；cargo-nextest 不执行文档测试）
test-doc *ARGS:
    cargo test --doc --all-features {{ARGS}}

# 专项基准测试
bench *ARGS:
    cargo bench {{ARGS}}



# 代码就地格式化（轻量，不排队）
fmt:
    cargo fmt

# 格式化检查（CI 校验用，不修改文件）
fmt-check:
    cargo fmt --check

# 修剪陈旧的 target/ 编译产物（保留近期已编译依赖；支持 --dry-run / --keep-days / --max-size）
clean-stale *ARGS:
    pengj-templates-cli target prune --dir . {{ARGS}}

# 一键全检查（CI 用；各子命令各自取锁，bque 原生防重入穿透）
ci: fmt-check check test