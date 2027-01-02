// Runs before the page is drawn, so the saved theme doesn't flash.
try {
  var theme = localStorage.getItem('trident-theme');
  if (theme === 'day' || theme === 'night') document.documentElement.dataset.theme = theme;
} catch (error) {
  // Private windows can refuse storage. The system setting is used instead.
}
