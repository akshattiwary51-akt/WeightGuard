# Release submission checklist

- [ ] Public GitHub repository URL: not supplied or verified.
- [ ] Public deployment URL: not provisioned or verified. Native Render Blueprint is `render.yaml`.
- [ ] Demo video URL: not recorded or supplied.
- [x] README, architecture, scanner methodology, and three-minute demo script are present.
- [x] Backend suite: 34 tests pass; Python compilation passes.
- [x] Clean npm install, `npm ls --depth=0`, TypeScript compile, and Vite production build pass.
- [x] Local Uvicorn + Vite smoke passes session login, upload, polling, report/history/download, cross-user denial, synthetic fixture, and logout.
- [ ] Public smoke test completed against deployed frontend and API origins.
- [ ] Docker image/runtime verified; Docker Desktop engine is unavailable.
- [ ] Visual demo screenshot/video captured.

Do not replace unchecked URLs with guesses. The project is not publicly deployed based on repository configuration alone.
