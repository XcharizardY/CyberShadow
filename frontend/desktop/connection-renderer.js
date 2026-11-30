const serverInput = document.querySelector('#server-address');
const connectButton = document.querySelector('#connect-button');
const personalButton = document.querySelector('#personal-button');
const errorBox = document.querySelector('#connection-error');
const connectionStatus = document.querySelector('#connection-status');
const initialConnectLabel = connectButton.textContent;

function showError(message) {
  errorBox.textContent = message;
  errorBox.hidden = !message;
}

window.cybershadowDesktop.getConnectionState().then(({ url, error }) => {
  if (url) serverInput.value = url;
  showError(error || '');
}).catch(() => showError('CyberShadow could not load its connection settings.'));

connectButton.addEventListener('click', async () => {
  showError('');
  if (!serverInput.reportValidity()) return;
  connectButton.disabled = true;
  personalButton.disabled = true;
  connectButton.textContent = 'Checking server address…';
  connectionStatus.textContent = 'Checking the address with your Company server.';
  try {
    await window.cybershadowDesktop.connectToCompanyServer(serverInput.value);
  } catch (error) {
    showError(error?.message || 'CyberShadow could not connect to that Company server.');
    connectionStatus.textContent = 'Your address is still here. Correct it or try connecting again.';
  } finally {
    connectButton.disabled = false;
    personalButton.disabled = false;
    connectButton.textContent = initialConnectLabel;
  }
});

personalButton.addEventListener('click', async () => {
  showError('');
  connectionStatus.textContent = 'Opening your Personal workspace on this computer.';
  connectButton.disabled = true;
  personalButton.disabled = true;
  try {
    await window.cybershadowDesktop.usePersonalWorkspace();
  } catch (error) {
    showError(error?.message || 'CyberShadow could not open the Personal workspace.');
    connectionStatus.textContent = 'Your Company server setting was not changed.';
    connectButton.disabled = false;
    personalButton.disabled = false;
  }
});
