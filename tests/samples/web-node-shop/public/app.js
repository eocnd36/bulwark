// Show a welcome banner from the URL fragment, e.g. /#welcome=Hello
const params = new URLSearchParams(location.hash.slice(1));
const banner = document.getElementById('banner');
if (banner && params.get('welcome')) {
  banner.innerHTML = params.get('welcome');
}
// Safe: static markup (decoy)
document.body.insertAdjacentText('beforeend', '');
