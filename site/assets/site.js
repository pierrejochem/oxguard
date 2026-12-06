/* Copy buttons for code blocks. The page works without this script. */
(function () {
  var blocks = document.querySelectorAll('.codeblock');
  if (!blocks.length) return;
  var live = document.createElement('div');
  live.setAttribute('role', 'status');
  live.className = 'sr-only';
  document.body.appendChild(live);
  function fallback(text) {
    var ta = document.createElement('textarea');
    ta.value = text; ta.setAttribute('readonly', '');
    ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
    return ok;
  }
  Array.prototype.forEach.call(blocks, function (block) {
    var pre = block.querySelector('pre');
    if (!pre) return;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'copy-btn';
    btn.textContent = 'Copy';
    btn.setAttribute('aria-label', 'Copy code to clipboard');
    btn.addEventListener('click', function () {
      var text = pre.innerText.replace(/\n$/, '');
      function done(ok) {
        btn.textContent = ok ? 'Copied' : 'Copy failed';
        btn.setAttribute('data-state', ok ? 'done' : 'fail');
        live.textContent = ok ? 'Copied to clipboard' : 'Copy failed';
        setTimeout(function () { btn.textContent = 'Copy'; btn.removeAttribute('data-state'); live.textContent = ''; }, 2000);
      }
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(fallback(text)); });
      } else { done(fallback(text)); }
    });
    block.appendChild(btn);
  });
})();
