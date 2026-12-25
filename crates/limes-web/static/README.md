# Static assets

- `htmx.min.js`: htmx 2.0.11 (0BSD), taken unmodified from the npm tarball
  `https://registry.npmjs.org/htmx.org/-/htmx.org-2.0.11.tgz` (`dist/htmx.min.js`).
  Tarball integrity (npm `dist.integrity`):
  `sha512-Thx/WtpeOQqSrqBCw/A1cwGJGg4UrVa3+sW0GmrM3p4gJgO89ecH4qtbnyzDDWFvBTqjnIMCgELTNt636dtamA==`
  File sha256: `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717`.
- `../src/icons.svg`: 63 icons of Lucide 1.96.0 (ISC; some derived from Feather, MIT) joined into one sprite, shapes
  unmodified, from the npm tarball `https://registry.npmjs.org/lucide-static/-/lucide-static-1.96.0.tgz` (`icons/*.svg`).
  Tarball integrity (npm `dist.integrity`):
  `sha512-xjj8LLed8VFbH0iG45D7SCUkA/kZbGWP0vCwsufIeZE2TaGMJ4b8yKMY6dguauvTaNpliK1ofjAfiIuHY0USzQ==`
  Both licence notices: `lucide-LICENSE.txt`. The sprite is compiled into the binary and `ui::icon` in
  `templates/_ui.html` writes an icon into the page as inline SVG.
- `inter/InterVariable.woff2`: Inter 4.1 (SIL Open Font License 1.1, `inter/LICENSE.txt`), unmodified from
  `https://github.com/rsms/inter/releases/download/v4.1/Inter-4.1.zip` (`web/InterVariable.woff2`).
  Zip sha256: `9883fdd4a49d4fb66bd8177ba6625ef9a64aa45899767dde3d36aa425756b11e`.
  File sha256: `693b77d4f32ee9b8bfc995589b5fad5e99adf2832738661f5402f9978429a8e3`.
- `archivo/archivo-*.woff2`: Archivo, variable in weight and width (SIL Open Font License 1.1, `archivo/LICENSE.txt`),
  for headings and large numbers. Unmodified from the npm tarball
  `https://registry.npmjs.org/@fontsource-variable/archivo/-/archivo-5.3.1.tgz` (`files/archivo-*-wdth-normal.woff2`).
  Tarball integrity (npm `dist.integrity`):
  `sha512-kslyKExv7f1/M2puYDcNKh7cqWIBkkjKguP4cX2luuXuAW4Ogzz9DFvm6g8p92sozdTBUaxum0KNyrLvZt+DYg==`
- `favicon.svg` and the scene in `templates/_frontier.html` are our own drawings.
