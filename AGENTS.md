# ARTEX 分支工作约定

本仓库的所有开发者和 agent 在执行 Git 操作前必须遵守以下约定。

## 分支职责

- `main`：只作为上游镜像，跟踪 `origin/main`。禁止直接在 `main` 上开发、提交定制代码，禁止将 `master` 合并回 `main`，禁止向 `origin/main` 推送定制提交。
- `master`：日常使用与集成分支，跟踪 `origin/master`。所有定制开发最终都合并到这里。
- `feat/<topic>`、`fix/<topic>`：临时开发分支，必须从最新的 `master` 创建；测试通过后合并回 `master` 并删除。
- `feat/magpie-local-provider` 已删除，相关定制代码已包含在 `master` 中，不要恢复该分支。

## 同步上游

`main` 只做 fast-forward，不 rebase、不强制推送：

```bash
git switch main
git fetch origin main
git merge --ff-only origin/main

git switch master
git merge main
# 在 master 上测试通过后
git push origin master
```

## 定制开发流程

```bash
git switch master
git pull --ff-only origin master
git switch -c feat/<topic>
# 开发并提交

git switch master
git pull --ff-only origin master
git merge --no-ff feat/<topic>
# 解决冲突并测试通过后
git push origin master
git branch -d feat/<topic>
# 如果临时分支推送过远程
git push origin --delete feat/<topic>
```

## 禁止事项

- 不要从 `main` 检出新开发分支，必须从 `master` 检出。
- 不要直接向 `main` 提交或推送定制修改。
- 不要在 `master` 上直接开发；`master` 只接收经过测试的临时分支合并。
- 不要强制推送或重写 `main`、`master` 的历史。
- 切换分支前先保证工作区干净，避免覆盖未提交改动。
