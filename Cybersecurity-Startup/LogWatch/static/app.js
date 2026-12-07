// LogWatch dashboard script (runs in the browser).
// Two jobs: (1) keep the page up to date by calling the LogWatch API,
//           (2) send a new simulated login event when the form is submitted.

// Shortcut: $('total') means document.getElementById('total')
const $ = (id) => document.getElementById(id);

// Download the numbers, events and alerts from the API and redraw the page.
async function refreshData() {
  try {
    // Ask for all three things at the same time (faster than one by one).
    const [statsRes, eventsRes, alertsRes] = await Promise.all([
      fetch('/api/stats'), fetch('/api/events'), fetch('/api/alerts')
    ]);
    if (!statsRes.ok || !eventsRes.ok || !alertsRes.ok) throw new Error('Could not load dashboard data');
    const stats = await statsRes.json();
    const events = await eventsRes.json();
    const alerts = await alertsRes.json();

    // Fill in the four counters at the top.
    $('total').textContent = stats.total_attempts;
    $('failed').textContent = stats.failed_logins;
    $('success').textContent = stats.successful_logins;
    $('alerts').textContent = stats.suspicious_ips;

    // Build one table row per event (or a friendly "empty" row).
    // escapeHtml() is essential: a username like <script> must show as text,
    // never run as code (that attack is called XSS).
    $('events').innerHTML = events.length ? events.map(e => `
      <tr><td>${escapeHtml(e.created_at)}</td><td>${escapeHtml(e.username)}</td>
      <td>${escapeHtml(e.ip_address)}</td><td><span class="tag ${e.outcome}">${escapeHtml(e.outcome)}</span></td></tr>
    `).join('') : '<tr><td colspan="4" class="empty">No events recorded yet.</td></tr>';

    // Build one box per alert.
    $('alert-list').innerHTML = alerts.length ? alerts.map(a => `
      <div class="alert"><strong>Repeated failed logins</strong><br>
      IP: ${escapeHtml(a.ip_address)} · ${a.failed_count} failures<br>
      <span class="muted">${escapeHtml(a.created_at)} UTC</span><br>
      <span class="muted">${escapeHtml(a.investigation || '')}</span></div>
    `).join('') : '<p class="empty">No alerts yet. Submit five failed attempts from the same IP within ten minutes.</p>';
  } catch (err) {
    $('message').textContent = err.message;   // show the problem to the user
  }
}

// Turn special characters into safe text so user data can never become HTML.
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, c => ({
    '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
  }[c]));
}

// When the form is submitted, send the event to POST /api/events.
$('event-form').addEventListener('submit', async (event) => {
  event.preventDefault();                       // stop the browser reloading the page
  const form = new FormData(event.target);
  const payload = Object.fromEntries(form.entries());   // {username, ip_address, outcome}
  $('message').textContent = 'Recording event...';
  try {
    const response = await fetch('/api/events', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},     // tells the API the body is JSON
      body: JSON.stringify(payload)
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.detail || 'Request failed');

    // Build a friendly message from the API's answer.
    let message = `Event recorded. Failed attempts from this IP in the last 10 minutes: ${result.failed_attempts_in_window}.`;
    if (result.bridge_result) message += result.bridge_result.error ? ` ${result.bridge_result.error}` : ' SecurityBridge investigation completed.';
    $('message').textContent = message;
    await refreshData();                        // show the new row straight away
  } catch (err) {
    $('message').textContent = err.message;
  }
});

refreshData();                         // load data when the page opens
setInterval(refreshData, 8000);        // and again every 8 seconds
