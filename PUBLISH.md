# Publishing Cerberus to GitHub (under `cyberaidev`)

The repository is already initialized and has a single initial commit **authored
as `cyberaidev`**. The steps below only need to add a remote and push — nothing in
this file has been run for you, and no remote has been added.

> **Before you push:** make sure your GitHub CLI / git credentials are the
> `cyberaidev` contributor (or an account with push access to
> `cyberaidev/Cerberus`). The commit author is already `cyberaidev`, but the
> *pusher* is whoever your auth resolves to.

Pick **one** of the two options below.

## Option A — GitHub CLI (creates the repo and pushes in one step)

Requires the [`gh` CLI](https://cli.github.com/) authenticated as `cyberaidev`
(check with `gh auth status`).

```bash
cd /path/to/Cerberus
gh repo create cyberaidev/Cerberus --public --source=. --remote=origin --push
```

This creates the public repo `cyberaidev/Cerberus`, wires up `origin`, and pushes
the current branch.

## Option B — Manual (create the empty repo on github.com, then push)

1. On github.com, create a new **empty** repository named `Cerberus` under the
   `cyberaidev` account (no README/license/gitignore — the repo already has them).
2. Then:

```bash
cd /path/to/Cerberus
git remote add origin git@github.com:cyberaidev/Cerberus.git
git branch -M main
git push -u origin main
```

(For HTTPS instead of SSH, use
`git remote add origin https://github.com/cyberaidev/Cerberus.git`.)

## Verify the author before/after pushing

The initial commit is authored as `cyberaidev`. Confirm with:

```bash
git log --format='%an <%ae>' -1
# expected: cyberaidev <cyberaidev@users.noreply.github.com>
```

After pushing, confirm the remote and branch:

```bash
git remote -v
git log --oneline -1
```

## Notes

- The local git identity was set **per-repository** (`git config --local`) to
  `cyberaidev <cyberaidev@users.noreply.github.com>`, so your global git identity
  was not changed.
- If you need to re-attribute an already-existing commit to a different identity,
  re-run the commit with `git commit --amend --reset-author` **after** setting the
  desired local `user.name` / `user.email`.
