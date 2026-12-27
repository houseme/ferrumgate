const languageMenu = document.querySelector('.language');
const menuButton = document.querySelector('.menu');
const navigation = document.querySelector('#navigation');
const languageButtons = languageMenu.querySelectorAll('button');
const description = document.querySelector('meta[name="description"]');
const englishTitle = document.title;
const englishDescription = description.content;
const notice = document.querySelector('.notice');

// The HTML is the complete English page, including the source for switching back.
const translations = Array.from(document.querySelectorAll('[data-zh]'), element =>
  [element, element.textContent]);
const labels = Array.from(document.querySelectorAll('[data-zh-label]'), element =>
  [element, element.getAttribute('aria-label')]);

function setLanguage(language) {
  const chinese = language === 'zh-CN';
  document.documentElement.lang = language;
  document.title = chinese ? 'FerrumGate — 用 Rust 编写的自托管网关' : englishTitle;
  description.content = chinese
    ? 'FerrumGate 是用 Rust 编写的开源自托管网关，支持反向代理、HTTPS 证书自动管理和 TCP/UDP 端口转发。'
    : englishDescription;
  for (const [element, english] of translations) {
    element.textContent = chinese ? element.dataset.zh : english;
  }
  for (const [element, english] of labels) {
    element.setAttribute('aria-label', chinese ? element.dataset.zhLabel : english);
  }
  for (const button of languageButtons) {
    button.setAttribute('aria-pressed', button.lang === language);
  }
  notice.textContent = '';
}

try {
  if (localStorage.getItem('ferrumgate-site-language') === 'zh-CN') setLanguage('zh-CN');
} catch {
  // Some browsers restrict storage on file: URLs.
}

for (const button of languageButtons) {
  button.addEventListener('click', () => {
    setLanguage(button.lang);
    languageMenu.open = false;
    languageMenu.querySelector('summary').focus();
    try {
      localStorage.setItem('ferrumgate-site-language', button.lang);
    } catch {
      // Switching still works for this page.
    }
    updateNavigation();
  });
}

function closeMenu() {
  menuButton.setAttribute('aria-expanded', 'false');
}

menuButton.addEventListener('click', () => {
  const opening = menuButton.getAttribute('aria-expanded') === 'false';
  menuButton.setAttribute('aria-expanded', opening);
  if (opening) navigation.querySelector('a').focus();
});

document.addEventListener('click', event => {
  if (!languageMenu.contains(event.target)) languageMenu.open = false;
  if (!menuButton.contains(event.target)) closeMenu();
});
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape') return;
  if (languageMenu.open) {
    languageMenu.open = false;
    languageMenu.querySelector('summary').focus();
  } else if (menuButton.getAttribute('aria-expanded') === 'true') {
    closeMenu();
    menuButton.focus();
  }
});

const sections = Array.from(navigation.querySelectorAll('a'), link =>
  [link, document.querySelector(link.hash)]);

function updateNavigation() {
  const atEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
  let current = sections[0][0];
  for (const [link, section] of sections) {
    if (atEnd || section.getBoundingClientRect().top <= window.innerHeight * 0.3) current = link;
  }
  if (current.hasAttribute('aria-current')) return;
  navigation.querySelector('[aria-current]').removeAttribute('aria-current');
  current.setAttribute('aria-current', 'location');
}

window.addEventListener('scroll', updateNavigation, { passive: true });
window.addEventListener('resize', updateNavigation);
updateNavigation();

let noticeTimer;
for (const button of document.querySelectorAll('.copy')) {
  button.addEventListener('click', async () => {
    const panel = button.closest('.editor, .command');
    const code = Array.from(panel.querySelectorAll('pre code')).find(item => item.getClientRects().length);
    const chinese = document.documentElement.lang === 'zh-CN';
    try {
      await navigator.clipboard.writeText(code.textContent);
      notice.textContent = chinese ? '已复制到剪贴板' : 'Copied to clipboard';
    } catch {
      // Leave the snippet selected for manual copy on insecure HTTP or denied access.
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      notice.textContent = chinese ? '已选中文字，请手动复制' : 'Text selected. Use your device’s Copy command.';
    }
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => { notice.textContent = ''; }, 2500);
  });
}
