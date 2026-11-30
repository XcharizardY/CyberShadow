const path = require('node:path');

function resolveDesktopAsset(root, pathname) {
  const relative = decodeURIComponent(pathname).replace(/^\//, '') || 'index.html';
  const target = path.resolve(root, relative);
  const insideRoot = path.relative(root, target);
  if (insideRoot.startsWith('..') || path.isAbsolute(insideRoot)) throw new Error('Asset path escaped the app bundle');
  return target;
}

module.exports = { resolveDesktopAsset };
