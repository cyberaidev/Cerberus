# Cutting the v0.2.0 release on GitHub

The commit and an **annotated tag `v0.2.0`** are already created locally, authored
as `cyberaidev`. Nothing below has been run for you — pushing and creating the
GitHub Release are the outward steps you perform.

> **Before you start:** confirm `gh auth status` shows the **`cyberaidev`** account
> active (it should). The tag/commit are authored as `cyberaidev`; the *pusher* is
> whoever your auth resolves to.

## 1. Push the commit and the tag

```bash
cd /Users/stefanoolivieri/Downloads/Cerberus
git push                 # pushes the v0.2.0 commit on main
git push origin v0.2.0   # pushes the annotated tag
```

## 2. Create the GitHub Release from the drafted notes

```bash
gh release create v0.2.0 \
  --repo cyberaidev/Cerberus \
  --title "v0.2.0 — Security hardening & quality pass" \
  --notes-file docs/release-notes/v0.2.0.md
```

(Or open https://github.com/cyberaidev/Cerberus/releases/new?tag=v0.2.0 and paste
the contents of `docs/release-notes/v0.2.0.md`.)

## 3. Verify

```bash
gh release view v0.2.0 --repo cyberaidev/Cerberus --web
git log --format='%an <%ae>' -1     # → cyberaidev <cyberaidev@users.noreply.github.com>
```

After the push, the CI workflow runs and the README CI badge goes live.

## Notes

- If `git push origin v0.2.0` reports the tag already exists remotely, delete and
  re-push only if you intend to move it: `git push origin :refs/tags/v0.2.0` then
  re-push.
- To also mark it the latest release explicitly, add `--latest` to the
  `gh release create` command.
