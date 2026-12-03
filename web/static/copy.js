// Copies the text of a [data-copy] button when it is clicked, and says so,
// like the copy button of a code block in a chat.
(function () {
  function copy(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    // Plain HTTP outside localhost has no clipboard API.
    return new Promise(function (resolve, reject) {
      var area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      var copied = false;
      try { copied = document.execCommand('copy'); } catch (error) { copied = false; }
      document.body.removeChild(area);
      if (copied) { resolve(); } else { reject(new Error('copy refused')); }
    });
  }

  document.querySelectorAll('[data-copy]').forEach(function (button) {
    var label = button.querySelector('.copy-label');
    var idle = label.innerHTML;
    var timer;
    button.addEventListener('click', function () {
      copy(button.querySelector('code').textContent).then(function () {
        button.classList.add('copied');
        label.innerHTML = '<svg viewBox="0 0 16 16" aria-hidden="true"><path fill="currentColor" d="M6.2 11.6 2.6 8l1.1-1.1 2.5 2.5 6.1-6.1 1.1 1.1z"/></svg> Copied';
      }, function () {
        label.textContent = 'Select it and copy by hand';
      });
      clearTimeout(timer);
      timer = setTimeout(function () {
        button.classList.remove('copied');
        label.innerHTML = idle;
      }, 2000);
    });
  });
})();
