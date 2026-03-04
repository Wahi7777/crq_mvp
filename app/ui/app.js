// Client-side orchestration for the Cyber Risk Quantification dashboard.
// Startup log to verify script load.
// eslint-disable-next-line no-console
console.log("CRQ UI JS loaded");

(function () {
  const apiBase = '';

  function $(id) {
    return document.getElementById(id);
  }

  function parseNumber(value, fallback) {
    if (typeof value === 'number') return value;
    if (typeof value !== 'string') return fallback;
    const cleaned = value.replace(/[\s,$]/g, '');
    const n = Number(cleaned);
    return Number.isFinite(n) ? n : fallback;
  }

  async function jsonFetch(path, options) {
    const res = await fetch(apiBase + path, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
    });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(`HTTP ${res.status}: ${text}`);
    }
    return res.json();
  }

  function formatCurrencyDollars(amount) {
    if (!Number.isFinite(amount)) return '$0';
    try {
      return new Intl.NumberFormat('en-US', {
        style: 'currency',
        currency: 'USD',
        maximumFractionDigits: 0,
      }).format(amount);
    } catch (e) {
      return `$${Math.round(amount).toLocaleString('en-US')}`;
    }
  }

  function formatPercent(prob) {
    return `${(prob * 100).toFixed(1)}%`;
  }

  function attachSliders() {
    const iterSlider = $('iterationsSlider');
    const iterDisplay = $('iterationsDisplay');
    if (iterSlider && iterDisplay) {
      iterSlider.addEventListener('input', () => {
        const v = parseInt(iterSlider.value, 10) || 0;
        iterDisplay.textContent = v.toLocaleString();
      });
    }

    const controlsSlider = $('controlsSlider');
    const controlsDisplay = $('controlsDisplay');
    if (controlsSlider && controlsDisplay) {
      controlsSlider.addEventListener('input', () => {
        const v = parseInt(controlsSlider.value, 10) || 0;
        controlsDisplay.textContent = `${v}%`;
      });
    }
  }

  async function runAssessment() {
    const runButtons = [$('runAssessmentBtn'), $('calculateImpactBtn')].filter(Boolean);
    runButtons.forEach((b) => (b.disabled = true));

    try {
      const targetInput = $('targetInput');
      const revenueInput = $('revenueInput');
      const employeesInput = $('employeesInput');
      const recordsInput = $('recordsInput');
      const iterSlider = $('iterationsSlider');
      const controlsSlider = $('controlsSlider');
      const openaiInput = $('openaiKeyInput');

      if (!targetInput) {
        throw new Error('Target input not found');
      }

      const target = targetInput.value.trim();
      if (!target) {
        throw new Error('Please enter a target domain or URL.');
      }

      const iterations = iterSlider ? parseInt(iterSlider.value, 10) || 10_000 : 10_000;
      const controlsPct = controlsSlider ? parseInt(controlsSlider.value, 10) || 0 : 0;
      const controlScore = Math.max(0, Math.min(5, controlsPct / 20));

      const revenue = parseNumber(revenueInput ? revenueInput.value : '0', 0);
      const employees = parseNumber(employeesInput ? employeesInput.value : '0', 0);
      const records = parseNumber(recordsInput ? recordsInput.value : '0', 0);

      const endpoints = employees * 2 || 100;
      const servers = employees * 0.1 || 20;

      const controls = {
        backups_and_recovery: controlScore,
        patch_management: controlScore,
        endpoint_protection: controlScore,
        network_segmentation: controlScore,
        multi_factor_auth: controlScore,
        privileged_access_mgmt: controlScore,
        email_filtering: controlScore,
        security_monitoring: controlScore,
        incident_response: controlScore,
        employee_training: controlScore,
      };

      const firmographics = {
        revenue,
        employees,
        customers: records,
        pii_records: records,
        endpoints,
        servers,
        working_days: 250,
      };

      const openaiKey = openaiInput && openaiInput.value ? openaiInput.value.trim() : null;

      // 1) Create scan job.
      const scanResp = await jsonFetch('/api/scan', {
        method: 'POST',
        body: JSON.stringify({
          target,
          authorization_confirmed: true,
          scan_profile: 'light',
        }),
      });
      const jobId = scanResp.job_id;

      // 2) Run scan.
      await jsonFetch(`/api/scan/run?job_id=${encodeURIComponent(jobId)}`, {
        method: 'POST',
      });

      // 3) Poll job result until completed/failed.
      let jobResult = null;
      const maxPollMs = 60_000;
      const pollIntervalMs = 1_000;
      const start = Date.now();

      /* eslint-disable no-constant-condition */
      while (true) {
        jobResult = await jsonFetch(`/api/jobs/${encodeURIComponent(jobId)}/result`, {
          method: 'GET',
        });
        if (jobResult.status === 'completed' || jobResult.status === 'failed') {
          break;
        }
        if (Date.now() - start > maxPollMs) {
          throw new Error('Scan did not complete in time.');
        }
        // eslint-disable-next-line no-await-in-loop
        await new Promise((r) => setTimeout(r, pollIntervalMs));
      }
      /* eslint-enable no-constant-condition */

      if (jobResult.status === 'failed') {
        throw new Error(jobResult.error || 'Scan job failed.');
      }

      // 4) Run risk computation for all three scenarios.
      const scenarios = ['ransomware', 'data_breach', 'ddos'];
      const riskByScenario = {};
      // Use full iteration count for primary scenario, fewer for others.
      // eslint-disable-next-line no-restricted-syntax
      for (const scenario of scenarios) {
        // eslint-disable-next-line no-await-in-loop
        const resp = await jsonFetch('/api/risk', {
          method: 'POST',
          body: JSON.stringify({
            job_id: jobId,
            scenario,
            controls,
            firmographics,
            iterations: scenario === 'ransomware' ? iterations : Math.max(500, Math.floor(iterations / 2)),
            openai_api_key: openaiKey,
          }),
        });
        riskByScenario[scenario] = resp;
      }

      const primaryRisk = riskByScenario.ransomware;

      updateKpis(primaryRisk);
      updateLecChart(primaryRisk);
      let scanResult = null;
      if (jobResult && jobResult.result && jobResult.result.raw) {
        try {
          scanResult = JSON.parse(jobResult.result.raw);
        } catch (e) {
          // eslint-disable-next-line no-console
          console.error('Failed to parse scan result JSON', e);
        }
      }
      updateExposureDistribution(scanResult);
      updateFindings(primaryRisk, scanResult);
      updateScenarioCards(riskByScenario);
    } catch (err) {
      // eslint-disable-next-line no-console
      console.error('Assessment error', err);
      alert(err.message || 'An error occurred while running the assessment.');
    } finally {
      runButtons.forEach((b) => (b.disabled = false));
    }
  }

  function updateKpis(riskResp) {
    const impact = riskResp.impact_summary || {};
    const likelihood = riskResp.likelihood || {};

    const expectedEl = $('expectedLossValue');
    if (expectedEl && typeof impact.expected_annual_loss === 'number') {
      expectedEl.textContent = formatCurrencyDollars(impact.expected_annual_loss);
    }

    const p95El = $('p95Value');
    if (p95El && typeof impact.p95 === 'number') {
      p95El.textContent = formatCurrencyDollars(impact.p95);
    }

    const topProbEl = $('topScenarioProbValue');
    if (topProbEl && typeof likelihood.annual_probability === 'number') {
      topProbEl.textContent = formatPercent(likelihood.annual_probability);
    }
  }

  function updateLecChart(riskResp) {
    if (typeof Plotly === 'undefined') {
      return;
    }
    const ex = riskResp.exceedance || {};
    const lec = ex.lec || {};
    const xs = Array.isArray(lec.x_loss) ? lec.x_loss : [];
    const ys = Array.isArray(lec.y_exceed_prob) ? lec.y_exceed_prob : [];
    if (!xs.length || xs.length !== ys.length) {
      return;
    }

    // Convert to $MM on x-axis and % on y-axis.
    const points = xs
      .map((v, i) => ({ x: v / 1_000_000, y: ys[i] * 100 }))
      .sort((a, b) => a.x - b.x);

    const xMillions = points.map((p) => p.x);
    const yPercent = points.map((p) => p.y);

    const trace = {
      x: xMillions,
      y: yPercent,
      type: 'scatter',
      mode: 'lines',
      fill: 'tozeroy',
      fillcolor: 'rgba(37, 99, 235, 0.15)',
      line: {
        color: '#2563EB',
        width: 2,
        shape: 'spline',
      },
      hovertemplate: 'Loss ≥ $%{x:.1f}M<br>Prob: %{y:.1f}%<extra></extra>',
      name: 'Loss Exceedance',
    };

    const layout = {
      margin: { t: 20, r: 20, b: 40, l: 50 },
      plot_bgcolor: '#111827',
      paper_bgcolor: '#111827',
      showlegend: false,
      xaxis: {
        title: {
          text: 'Loss Exposure ($ Millions)',
          font: { color: '#9CA3AF', size: 12 },
        },
        gridcolor: '#1F2937',
        zerolinecolor: '#1F2937',
        tickfont: { color: '#9CA3AF' },
      },
      yaxis: {
        title: {
          text: 'Probability of Loss or Greater (%)',
          font: { color: '#9CA3AF', size: 12 },
        },
        gridcolor: '#1F2937',
        zerolinecolor: '#1F2937',
        tickfont: { color: '#9CA3AF' },
      },
      hovermode: 'closest',
    };

    const config = {
      responsive: true,
      displayModeBar: false,
      displaylogo: false,
    };

    Plotly.newPlot('lecChart', [trace], layout, config);
  }

  function updateExposureDistribution(scanResult) {
    const highBar = $('exposureHighBar');
    const medBar = $('exposureMedBar');
    const lowBar = $('exposureLowBar');
    const highLabel = $('exposureHighLabel');
    const medLabel = $('exposureMedLabel');
    const lowLabel = $('exposureLowLabel');

    if (!highBar || !medBar || !lowBar) {
      return;
    }

    if (!scanResult) {
      // Reset to default visual if we have no scan data.
      const defaults = { high: 15, med: 35, low: 50 };
      highBar.style.width = `${defaults.high}%`;
      medBar.style.width = `${defaults.med}%`;
      lowBar.style.width = `${defaults.low}%`;
      if (highLabel) highLabel.textContent = `HIGH ${defaults.high}%`;
      if (medLabel) medLabel.textContent = `MED ${defaults.med}%`;
      if (lowLabel) lowLabel.textContent = `LOW ${defaults.low}%`;
      return;
    }

    const emailSec = scanResult.email_security || {};
    const secHeaders = (scanResult.security_headers && Array.isArray(scanResult.security_headers.per_url))
      ? scanResult.security_headers.per_url
      : [];
    const tlsPerHost = (scanResult.tls && Array.isArray(scanResult.tls.per_host))
      ? scanResult.tls.per_host
      : [];

    // Compute a simple "medium-severity" count from passive findings.
    // We deliberately do NOT model any "high" severity here; red should
    // only appear if we later introduce explicit high/critical findings.
    let mediumCount = 0;

    // Email: missing DMARC/SPF are medium concerns.
    if (!emailSec.dmarc_present) {
      mediumCount += 1;
    }
    if (!emailSec.spf_present) {
      mediumCount += 1;
    }

    // TLS: cert expiring soon is a medium concern.
    const tlsExpiring = tlsPerHost.some(
      (e) => typeof e.cert_days_remaining === 'number' && e.cert_days_remaining < 30,
    );
    if (tlsExpiring) {
      mediumCount += 1;
    }

    // Headers: low score (<0.6) counts as a medium concern.
    let headerScore = null;
    if (secHeaders.length) {
      let total = 0;
      secHeaders.forEach((h) => {
        let present = 0;
        const denom = 5;
        if (h.strict_transport_security) present += 1;
        if (h.content_security_policy) present += 1;
        if (h.x_frame_options) present += 1;
        if (h.x_content_type_options) present += 1;
        if (h.referrer_policy) present += 1;
        total += present / denom;
      });
      headerScore = total / secHeaders.length;
    }

    if (headerScore != null && headerScore < 0.6) {
      mediumCount += 1;
    }

    let highPct;
    let medPct;
    let lowPct;
    if (mediumCount === 0) {
      // Only low-severity signals → fully green bar.
      highPct = 0;
      medPct = 0;
      lowPct = 100;
    } else if (mediumCount === 1) {
      // One medium issue → some amber, still mostly green.
      highPct = 0;
      medPct = 30;
      lowPct = 70;
    } else {
      // Multiple medium issues → more amber, less green.
      highPct = 0;
      medPct = 50;
      lowPct = 50;
    }

    highBar.style.width = `${highPct.toFixed(0)}%`;
    medBar.style.width = `${medPct.toFixed(0)}%`;
    lowBar.style.width = `${lowPct.toFixed(0)}%`;

    if (highLabel) highLabel.textContent = `HIGH ${highPct.toFixed(0)}%`;
    if (medLabel) medLabel.textContent = `MED ${medPct.toFixed(0)}%`;
    if (lowLabel) lowLabel.textContent = `LOW ${lowPct.toFixed(0)}%`;
  }

  function updateFindings(riskResp, scanResult) {
    const body = $('findingsBody');
    if (!body) return;

    if (!scanResult) {
      return;
    }

    const subdomains = Array.isArray(scanResult.subdomains) ? scanResult.subdomains : [];
    const liveUrls = Array.isArray(scanResult.live_urls) ? scanResult.live_urls : [];
    const tlsPerHost = (scanResult.tls && Array.isArray(scanResult.tls.per_host))
      ? scanResult.tls.per_host
      : [];
    const emailSec = scanResult.email_security || {};
    const secHeaders = (scanResult.security_headers && Array.isArray(scanResult.security_headers.per_url))
      ? scanResult.security_headers.per_url
      : [];

    // Compute simple aggregates.
    const numSubdomains = subdomains.length;
    const numLiveUrls = liveUrls.length;

    const tlsVersions = Array.from(
      new Set(
        tlsPerHost
          .filter((e) => !e.tls_probe_failed && e.tls_version)
          .map((e) => String(e.tls_version)),
      ),
    );
    const certRisk = tlsPerHost.some(
      (e) => typeof e.cert_days_remaining === 'number' && e.cert_days_remaining < 30,
    );

    let headerScore = null;
    if (secHeaders.length) {
      let total = 0;
      secHeaders.forEach((h) => {
        let present = 0;
        const denom = 5;
        if (h.strict_transport_security) present += 1;
        if (h.content_security_policy) present += 1;
        if (h.x_frame_options) present += 1;
        if (h.x_content_type_options) present += 1;
        if (h.referrer_policy) present += 1;
        total += present / denom;
      });
      headerScore = total / secHeaders.length;
    }

    const emailStatusParts = [];
    if (emailSec.spf_present) emailStatusParts.push('SPF');
    if (emailSec.dmarc_present) emailStatusParts.push('DMARC');
    if (emailSec.dkim_present) emailStatusParts.push('DKIM');
    const emailStatus = emailStatusParts.length
      ? `Present: ${emailStatusParts.join(', ')}`
      : 'No SPF/DMARC/DKIM detected';

    const headerScoreLabel = headerScore != null
      ? `${Math.round(headerScore * 100)}%`
      : 'N/A';

    // Rebuild findings table body using the existing style.
    body.innerHTML = '';

    function addRow(severityLabel, severityClass, category, title, tags, riskImpact) {
      const tr = document.createElement('tr');
      tr.className = 'hover:bg-bg-elevated/50 transition-colors';
      tr.innerHTML = `
        <td class="px-6 py-3">
          <span class="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-medium ${severityClass}">
            ${severityLabel}
          </span>
        </td>
        <td class="px-6 py-3 text-text-primary">${category}</td>
        <td class="px-6 py-3 text-text-primary font-medium">${title}</td>
        <td class="px-6 py-3">
          ${tags
            .map(
              (t) => `<span class="inline-flex items-center px-2 py-0.5 rounded text-[10px] bg-bg-elevated text-text-secondary border border-border mr-1 mb-1">${t}</span>`,
            )
            .join('')}
        </td>
        <td class="px-6 py-3 text-right text-text-primary font-mono">${riskImpact}</td>
      `;
      body.appendChild(tr);
    }

    // Row: attack surface summary.
    addRow(
      'INFO',
      'bg-risk-low/10 text-risk-low border border-risk-low/20',
      'Attack Surface',
      `Subdomains: ${numSubdomains}, Live URLs: ${numLiveUrls}`,
      ['passive-scan'],
      'Info',
    );

    // Row: TLS summary.
    addRow(
      certRisk ? 'MEDIUM' : 'LOW',
      certRisk
        ? 'bg-risk-medium/10 text-risk-medium border border-risk-medium/20'
        : 'bg-risk-low/10 text-risk-low border border-risk-low/20',
      'TLS',
      tlsVersions.length ? `TLS versions observed: ${tlsVersions.join(', ')}` : 'TLS probe failed or not available',
      certRisk ? ['cert-expiry<30d'] : ['cert-ok'],
      certRisk ? 'Med' : 'Low',
    );

    // Row: Email security.
    addRow(
      emailSec.dmarc_present ? 'LOW' : 'MEDIUM',
      emailSec.dmarc_present
        ? 'bg-risk-low/10 text-risk-low border border-risk-low/20'
        : 'bg-risk-medium/10 text-risk-medium border border-risk-medium/20',
      'Email Security',
      emailStatus,
      ['spf', 'dmarc', 'dkim'],
      emailSec.dmarc_present ? 'Low' : 'Med',
    );

    // Row: HTTP header hygiene.
    addRow(
      headerScore != null && headerScore < 0.6 ? 'MEDIUM' : 'LOW',
      headerScore != null && headerScore < 0.6
        ? 'bg-risk-medium/10 text-risk-medium border border-risk-medium/20'
        : 'bg-risk-low/10 text-risk-low border border-risk-low/20',
      'HTTP Headers',
      `Security header score: ${headerScoreLabel}`,
      ['HSTS', 'CSP', 'XFO', 'XCTO', 'Referrer-Policy'],
      headerScore != null && headerScore < 0.6 ? 'Med' : 'Low',
    );
  }

  function updateScenarioCards(riskByScenario) {
    if (!riskByScenario) return;

    const map = [
      { key: 'ransomware', expectedId: 'scenarioRansExpected', p95Id: 'scenarioRansP95' },
      { key: 'ddos', expectedId: 'scenarioDdosExpected', p95Id: 'scenarioDdosP95' },
      { key: 'data_breach', expectedId: 'scenarioBreachExpected', p95Id: 'scenarioBreachP95' },
    ];

    map.forEach(({ key, expectedId, p95Id }) => {
      const risk = riskByScenario[key];
      if (!risk || !risk.impact_summary) return;
      const expVal = risk.impact_summary.expected_annual_loss;
      const p95Val = risk.impact_summary.p95;
      const expEl = $(expectedId);
      const p95El = $(p95Id);
      if (expEl && typeof expVal === 'number') {
        expEl.textContent = formatCurrencyDollars(expVal);
      }
      if (p95El && typeof p95Val === 'number') {
        p95El.textContent = formatCurrencyDollars(p95Val);
      }
    });
  }

  function init() {
    attachSliders();

    // Prefer explicit IDs if present, otherwise fall back to first button containing 'Run'.
    const explicitButtons = [
      $('runAssessmentBtn'),
      $('calculateImpactBtn'),
      $('runAssessment'),
    ].filter(Boolean);

    let triggers = explicitButtons;
    if (!triggers.length) {
      const allButtons = Array.from(document.querySelectorAll('button'));
      triggers = allButtons.filter((btn) => {
        const text = (btn.textContent || '').toLowerCase();
        return text.includes('run') || text.includes('calculate');
      });
    }

    // Ensure we have a status element for user feedback.
    let statusEl = $('statusText');
    if (!statusEl) {
      statusEl = document.createElement('div');
      statusEl.id = 'statusText';
      statusEl.style.position = 'fixed';
      statusEl.style.bottom = '12px';
      statusEl.style.right = '12px';
      statusEl.style.zIndex = '9999';
      statusEl.style.padding = '6px 10px';
      statusEl.style.borderRadius = '6px';
      statusEl.style.fontSize = '11px';
      statusEl.style.background = 'rgba(15,23,42,0.9)';
      statusEl.style.color = '#e5e7eb';
      statusEl.style.border = '1px solid rgba(55,65,81,0.8)';
      statusEl.textContent = 'Ready';
      document.body.appendChild(statusEl);
    }

    function setStatus(msg) {
      if (statusEl) statusEl.textContent = msg;
    }

    triggers.forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.preventDefault();
        // eslint-disable-next-line no-console
        console.log('clicked run');
        setStatus('Running assessment...');
        runAssessment().finally(() => setStatus('Ready'));
      });
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();

