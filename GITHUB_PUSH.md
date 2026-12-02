# 推送到 GitHub

远程仓库已经建好：`https://github.com/weiweinews/vuln-alert-assistant`

本地仓库也已准备好：
- 提交 `0046155`（v1.0.4 全部源码 + 文档 + 40MB exe）
- 分支已切为 `main`，远程地址已配置好
- 待推送 35 个文件，无敏感信息

你只需要做两件事：**生成访问令牌** + **执行推送**。

## 第 1 步：生成 Personal Access Token（PAT）

GitHub 从 2022 年起不再接受账号密码推送，必须用令牌。

1. 打开 https://github.com/settings/tokens
2. 点击 **Generate new token** → **Generate new token (classic)**
3. 填写：
   - Note：`vuln-alert-push`
   - Expiration：选 `90 days`（或 No expiration）
   - 勾选权限：**`repo`**（展开后保持全选，这是推送私有/公开仓库必需的）
4. 拉到最底部点 **Generate token**
5. 复制生成的令牌（`ghp_` 开头，**只显示一次**，先粘贴到记事本备用）

## 第 2 步：执行推送

在项目目录打开终端（Git Bash 或 CMD），执行一条命令：

```bash
cd "C:/Users/weiwe/WorkBuddy/2026-12-01-13-55-14/vuln_alert"
git push -u origin main
```

弹出登录框时（或命令行提示时）：
- **Username**：`weiweinews`
- **Password**：粘贴第 1 步生成的 PAT（`ghp_...`）

推送 40MB exe 可能需要几十秒到几分钟，耐心等待。看到类似下面的输出就成功了：

```
Enumerating objects: 42, done.
Writing objects: 100% (42/42), 40.98 MiB | 2.34 MiB/s, done.
To https://github.com/weiweinews/vuln-alert-assistant.git
 * [new branch]      main -> main
```

## 第 3 步：验证

打开 https://github.com/weiweinews/vuln-alert-assistant ，确认：
- README.md 正常显示（带徽章和说明）
- `dist/漏洞预警助手.exe` 可以点击下载
- `app/` 目录下有全部源码

## 常见问题

**Q: 推送时提示 `remote: Permission denied`？**
令牌权限没勾全。回到第 1 步重新生成，确认勾选了 `repo` 下的所有子项。

**Q: 提示 `failed to push some refs` / `Updates were rejected`？**
说明远程仓库有本地没有的提交（比如建仓时误勾了 README）。先执行：
```bash
git pull origin main --allow-unrelated-histories
git push -u origin main
```

**Q: 不想每次输入令牌？**
Windows 上可启用凭据缓存：
```bash
git config --global credential.helper manager
```
之后再推送会记住凭据。

**Q: 以后代码更新了怎么推送？**
```bash
cd "C:/Users/weiwe/WorkBuddy/2026-12-01-13-55-14/vuln_alert"
git add -A
git commit -m "说明这次改了什么"
git push
```
