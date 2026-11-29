---
title: DOM XSS in Vditor.preview media rendering bypasses sanitize
summary: A crafted link in Markdown that Vditor renders runs the attacker's JavaScript in the viewer's browser, with no click and with sanitize left on.
ghsa: GHSA-x2mx-f527-mxr9
repo: Vanessa219/vditor
severity: medium
cwes: [CWE-79]
ecosystem: npm
packages:
  - { name: vditor, affected: '<= 4.0.0', patched: 4.0.1 }
fixes:
  - https://github.com/Vanessa219/vditor/commit/84c1cf15987adaf9cc93f02d24731102c2713092
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Vanessa219, role: coordinator }
  - { login: Vanessa219, role: remediation_developer }
timeline:
  - { date: 2026-10-17, event: reported }
  - { date: 2026-10-18, event: patched }
  - { date: 2026-10-18, event: released, note: 4.0.1 }
  - { date: 2026-10-18, event: published }
links:
  - { label: 4.0.1 release notes, url: 'https://github.com/Vanessa219/vditor/releases/tag/v4.0.1' }
---

## Summary

Rendering untrusted Markdown with `Vditor.preview` (or the editor's live preview) runs attacker JavaScript under the default `sanitize: true`. The media renderer re-reads a link's href from the DOM after sanitisation and drops it into a `<video>`/`<audio>` tag unescaped, so a crafted link fires an `onerror` handler with no user interaction.

## Proof of concept

Against the published `vditor@4.0.0` with default options, rendering this Markdown pops `alert(document.domain)` with no click:

```html
<a href='x" onerror="alert(document.domain)" y="a.mp4'>click</a>
```

What happens, step by step:

- `Vditor.preview(element, markdown)` renders through the Lute sanitizer, which keeps the anchor but entity-encodes the quotes: `<a href="x&#34; onerror=&#34;alert(document.domain)&#34; y=&#34;a.mp4">`.
- The HTML is inserted with `previewElement.innerHTML = html`, which decodes the entities, so `getAttribute("href")` now returns `x" onerror="alert(document.domain)" y="a.mp4`.
- `mediaRender` sees the `.mp4` suffix and builds `<video controls="controls" src="${url}">` from that raw value, producing `<video controls="controls" src="x" onerror="alert(document.domain)" y="a.mp4"></video>`.
- The bogus `src` fails to load, the injected `onerror` fires, and the script runs in the page's origin.

The `.mp3`/`.wav`/`.flac` suffixes reach the same unescaped splice through `audioRender`. I reproduced this in headless Chrome against the npm build: the rendered node is the `<video ... onerror=...>` above and the alert reads back `document.domain`.

The sink is `src/ts/markdown/mediaRender.ts`, where `videoRender`/`audioRender` interpolate `url` (from `aElement.getAttribute("href")`) straight into a string passed to `insertAdjacentHTML`. The media pass is on by default via `render.media.enable`.

## Impact

An application that uses Vditor to display Markdown written by other people (comments, posts, shared documents) lets an attacker run script in a viewer's session, so session theft and actions as the viewer. It works under the default configuration of a feature documented as XSS-filtering, so relying on `sanitize` does not stop it.

This matters where Vditor renders untrusted Markdown. An editor that only ever renders its own author's content is self-XSS.

## Maintainer update / 维护者补充

### Fix / 修复

The fix is implemented in [84c1cf15987adaf9cc93f02d24731102c2713092](https://github.com/Vanessa219/vditor/commit/84c1cf15987adaf9cc93f02d24731102c2713092). Video, audio, and provider iframe elements are now created using DOM APIs, with URLs assigned using `setAttribute("src", url)` instead of interpolated into HTML. Quotes in decoded URLs remain attribute data and cannot introduce event-handler attributes. Existing media controls and provider URL conversions are preserved.

修复已包含在上述提交中。音视频和第三方视频 iframe 统一使用 DOM API 创建，通过 `setAttribute("src", url)` 设置地址，避免将解码后的 URL 拼接成 HTML。URL 中的引号不再能生成事件属性，原有媒体控件及视频站点地址转换行为保持不变。

### Verification / 验证

A browser comparison using the sanitized Markdown-to-media path confirmed that the original code created an injected `onerror` attribute and executed the test handler when an error event was dispatched; the patched code created no such attribute and did not execute the handler. All 21 focused browser regression cases passed, covering video/audio suffixes, iframe attribute injection, and normal conversions for eight video providers. TypeScript and lint checks also passed. These checks cover the shared media renderer and sanitizer path, not a full end-to-end test of a released npm package.

浏览器对比验证确认：在经过净化的 Markdown 转媒体流程中，旧代码会生成注入的 `onerror` 属性，并在触发错误事件时执行测试代码；修复后不再生成该属性或执行代码。21 个专项浏览器回归用例通过，覆盖音视频后缀、iframe 属性注入及八种视频站点的正常转换，类型检查和 lint 也已通过。这些验证针对共享媒体渲染器及净化流程，尚不代表已对发布后的 npm 包完成端到端验证。

### Release status / 发布状态

The fix has been released in npm version `4.0.1`. Please upgrade to `4.0.1` or later. The reported affected range is `<= 4.0.0`; the earliest affected version has not been independently established.

修复已随 npm `4.0.1` 发布，请升级至 `4.0.1` 或更高版本。报告中的受影响范围为 `<= 4.0.0`，最早受影响版本尚未独立核实。

### Workaround / 临时缓解

Disable automatic media rendering when displaying untrusted Markdown:

展示不可信 Markdown 时，可以临时关闭自动媒体渲染：

```js
// Vditor.preview(element, markdown, options)
{ render: { media: { enable: false } } }

// new Vditor(element, options)
{ preview: { render: { media: { enable: false } } } }
```

This disables automatic conversion of links to media players. Keep sanitization enabled. Applications that call `Vditor.mediaRender()` directly should also avoid calling it on untrusted content until they upgrade.

此设置会关闭链接到媒体播放器的自动转换，请继续保持净化功能开启。直接调用 `Vditor.mediaRender()` 的应用，在升级前也应避免对不可信内容执行该方法。

Thank you for reporting this vulnerability. Please test version `4.0.1` and let us know if you encounter any remaining issues.

感谢报告此漏洞。欢迎测试 `4.0.1` 并反馈是否仍有问题。
