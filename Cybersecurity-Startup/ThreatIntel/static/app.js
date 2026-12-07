// ThreatIntel page script (runs in the browser).
// Two jobs: (1) send an IP address to the API and show the verdict,
//           (2) show the history of past investigations.

// Shortcut for document.getElementById
const $ = id => document.getElementById(id);

// Make user/API text safe to put inside HTML (prevents XSS).
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

// Download recent investigations and draw them as table rows.
async function loadHistory() {
  const response = await fetch('/api/investigations');   // GET request to our own API
  const rows = await response.json();
  $('history').innerHTML = rows.length ? rows.map(r => `
    <tr><td>${escapeHtml(r.created_at)}</td><td>${escapeHtml(r.ip_address)}</td>
    <td class="risk ${escapeHtml(r.risk_level)}">${escapeHtml(r.risk_level)}</td><td>${r.risk_score}/100</td></tr>
  `).join('') : '<tr><td colspan="4" class="empty">No investigations yet.</td></tr>';
}

// When the form is submitted, POST the IP address as JSON to /api/investigate.
$('lookup-form').addEventListener('submit', async e => {
  e.preventDefault();                                     // don't reload the page
  $('result').textContent = 'Investigating...';
  try {
    const response = await fetch('/api/investigate', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({ip_address:$('ip').value.trim()})
    });
    const data = await response.json();
    // 422 = invalid IP; the API puts the reason in "detail".
    if (!response.ok) throw new Error(data.detail || 'Investigation failed');
    $('result').innerHTML = `<div class="result"><div class="risk ${escapeHtml(data.risk_level)}">${escapeHtml(data.risk_level)} risk · ${data.risk_score}/100</div><p><strong>${escapeHtml(data.ip_address)}</strong></p><p>${escapeHtml(data.reason)}</p><small class="muted">Source: local demonstration list</small></div>`;
    await loadHistory();                                  // add the new line to the table
  } catch (err) { $('result').textContent = err.message; }
});

loadHistory();    // fill the history table when the page opens
