
import { useState, useEffect, useCallback } from 'react'
import './App.css'

const API_URL = 'http://localhost:8081/api'
const ML_API_URL = 'http://127.0.0.1:8000'

function App() {
  const [url, setUrl] = useState('')
  const [result, setResult] = useState(null)
  const [history, setHistory] = useState([])

  const [loading, setLoading] = useState(false)
  const [historyLoading, setHistoryLoading] = useState(false)

  const [error, setError] = useState('')
  const [historyError, setHistoryError] = useState('')

  // MODEL DASHBOARD STATES
  const [evaluation, setEvaluation] = useState(null)
  const [featureImportance, setFeatureImportance] = useState([])
  const [dashboardLoading, setDashboardLoading] = useState(true)
  const [dashboardError, setDashboardError] = useState('')

  // FETCH SCAN HISTORY
  const fetchHistory = useCallback(async () => {
    setHistoryLoading(true)
    setHistoryError('')

    try {
      const response = await fetch(`${API_URL}/history`)

      if (!response.ok) {
        throw new Error(`History API error: ${response.status}`)
      }

      const data = await response.json()

      let records = []

      if (Array.isArray(data)) {
        records = data
      } else if (Array.isArray(data.value)) {
        records = data.value
      } else if (Array.isArray(data.content)) {
        records = data.content
      } else if (data._embedded) {
        const embeddedData = Object.values(data._embedded)
        records = embeddedData.find(Array.isArray) || []
      }

      setHistory(records)

    } catch (err) {
      console.error('History fetching error:', err)
      setHistoryError(err.message)

    } finally {
      setHistoryLoading(false)
    }
  }, [])

  // FETCH MODEL DASHBOARD DATA
  const fetchDashboardData = useCallback(async () => {
    setDashboardLoading(true)
    setDashboardError('')

    try {
      const [evaluationResponse, featureResponse] =
        await Promise.all([
          fetch(`${ML_API_URL}/model/evaluation`),
          fetch(`${ML_API_URL}/model/feature-importance`)
        ])

      if (!evaluationResponse.ok) {
        throw new Error('Unable to fetch model evaluation data.')
      }

      if (!featureResponse.ok) {
        throw new Error('Unable to fetch feature importance data.')
      }

      const evaluationData = await evaluationResponse.json()
      const featureData = await featureResponse.json()

      setEvaluation(evaluationData)
      setFeatureImportance(featureData.topFeatures || [])

    } catch (err) {
      console.error('Dashboard API error:', err)

      setDashboardError(
        err.message === 'Failed to fetch'
          ? 'Cannot connect to ML service. Check whether it is running on port 8000 and CORS is enabled.'
          : err.message
      )

    } finally {
      setDashboardLoading(false)
    }
  }, [])

  // LOAD DATA WHEN PAGE OPENS
  useEffect(() => {
    fetchHistory()
    fetchDashboardData()
  }, [fetchHistory, fetchDashboardData])

  // SCAN URL
  const handleScan = async (e) => {
    e.preventDefault()

    if (!url.trim()) {
      setError('Please enter a URL to scan.')
      return
    }

    setLoading(true)
    setError('')
    setResult(null)

    try {
      const response = await fetch(`${API_URL}/scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          url: url.trim()
        })
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(
          data.error || data.message || 'URL scanning failed'
        )
      }

      setResult(data)

      await fetchHistory()

    } catch (err) {
      console.error('Scan error:', err)

      setError(
        err.message === 'Failed to fetch'
          ? 'Cannot connect to backend. Please check Spring Boot on port 8081.'
          : err.message
      )

    } finally {
      setLoading(false)
    }
  }

  // RISK CLASS
  const getRiskClass = (level) => {
    if (level === 'HIGH') return 'high'
    if (level === 'MEDIUM') return 'medium'
    return 'low'
  }

  // CHECK NUMERIC OR BOOLEAN FEATURES
  const isFeatureActive = (value) => {
    return value === true || value === 1 || value === '1'
  }

  // GENERATE DETECTED INDICATORS
  const getDetectedIndicators = (scan) => {
    if (
      Array.isArray(scan?.indicators) &&
      scan.indicators.length > 0
    ) {
      return scan.indicators
    }

    const features = scan?.mlFeatures || {}
    const indicators = []

    if (isFeatureActive(features.has_suspicious_word)) {
      indicators.push(
        'Suspicious words detected in the URL, such as login or verify.'
      )
    }

    if (isFeatureActive(features.has_at_symbol)) {
      indicators.push(
        'URL contains an @ symbol, which can mislead users.'
      )
    }

    if (isFeatureActive(features.has_ip_address)) {
      indicators.push(
        'URL uses an IP address instead of a regular domain name.'
      )
    }

    if (isFeatureActive(features.has_punycode)) {
      indicators.push(
        'URL contains Punycode, which can be used for domain impersonation.'
      )
    }

    if (isFeatureActive(features.is_shortened)) {
      indicators.push(
        'Shortened URL detected. Its final destination may be hidden.'
      )
    }

    if (Number(features.hyphen_count) >= 2) {
      indicators.push(
        'Multiple hyphens detected in the URL.'
      )
    }

    if (Number(features.subdomain_count) >= 2) {
      indicators.push(
        'Multiple subdomains detected.'
      )
    }

    if (isFeatureActive(features.has_https_word_in_domain)) {
      indicators.push(
        'The domain contains the word HTTPS, which may imitate a secure website.'
      )
    }

    if (isFeatureActive(features.has_double_slash_in_path)) {
      indicators.push(
        'An additional double slash was detected in the URL path.'
      )
    }

    const prediction = String(
      scan?.mlPrediction || scan?.prediction || ''
    ).toUpperCase()

    if (prediction === 'PHISHING') {
      indicators.push(
        'Random Forest model classified this URL as PHISHING.'
      )
    }

    if (prediction === 'SUSPICIOUS') {
      indicators.push(
        'Random Forest model classified this URL as SUSPICIOUS.'
      )
    }

    return indicators
  }

  // GENERATE SECURITY EXPLANATIONS
  const getSecurityExplanations = (scan) => {
    if (
      Array.isArray(scan?.explanations) &&
      scan.explanations.length > 0
    ) {
      return scan.explanations
    }

    const explanations = []

    const prediction = String(
      scan?.mlPrediction || scan?.prediction || ''
    ).toUpperCase()

    const confidence = scan?.mlConfidence
    const riskLevel = String(scan?.riskLevel || '').toUpperCase()

    if (prediction === 'PHISHING') {
      explanations.push(
        'The machine learning model identified this URL as a potential phishing website.'
      )
    }

    if (prediction === 'SUSPICIOUS') {
      explanations.push(
        'The machine learning model identified suspicious characteristics in this URL.'
      )
    }

    if (prediction === 'LEGITIMATE') {
      explanations.push(
        'The model classified this URL as legitimate. Always verify websites before sharing sensitive information.'
      )
    }

    if (confidence !== undefined && confidence !== null) {
      explanations.push(
        `Random Forest model confidence: ${confidence}%.`
      )
    }

    if (riskLevel === 'HIGH') {
      explanations.push(
        'This URL has a high security risk. Avoid opening it or entering personal information.'
      )
    }

    if (riskLevel === 'MEDIUM') {
      explanations.push(
        'Exercise caution and independently verify the website.'
      )
    }

    if (riskLevel === 'LOW') {
      explanations.push(
        'The URL has a low calculated risk. This does not guarantee that the website is completely safe.'
      )
    }

    const features = scan?.mlFeatures || {}

    if (isFeatureActive(features.uses_https)) {
      explanations.push(
        'HTTPS is enabled, but HTTPS alone does not guarantee legitimacy.'
      )
    } else {
      explanations.push(
        'HTTPS encryption was not detected.'
      )
    }

    if (isFeatureActive(features.has_suspicious_word)) {
      explanations.push(
        'The URL contains suspicious keywords associated with phishing attempts.'
      )
    }

    if (isFeatureActive(features.has_ip_address)) {
      explanations.push(
        'Using an IP address instead of a recognizable domain can be a warning sign.'
      )
    }

    return explanations
  }

  const detectedIndicators = result
    ? getDetectedIndicators(result)
    : []

  const securityExplanations = result
    ? getSecurityExplanations(result)
    : []

  // FORMAT FEATURE IMPORTANCE
  const formatFeatureName = (name) => {
    return name
      .replaceAll('_', ' ')
      .replace(/\b\w/g, char => char.toUpperCase())
  }

  return (
    <div className="app-container">

      {/* HEADER */}
      <header className="header">

        <div className="brand">
          <div className="brand-icon">🛡️</div>

          <div>
            <h2>CyberShield AI</h2>
            <p>Smart URL Threat Intelligence</p>
          </div>
        </div>

        <div className="system-status">
          <span className="status-dot"></span>
          Threat Detection Dashboard
        </div>

      </header>

      <main className="main-content">

        {/* WELCOME */}
        <section className="welcome-section">

          <div className="welcome-tag">
            AI POWERED SECURITY
          </div>

          <h1>
            Smart URL Phishing
            <span> Detection System</span>
          </h1>

          <p>
            Analyze suspicious URLs, identify phishing indicators,
            and evaluate cyber threats using intelligent risk analysis.
          </p>

        </section>

        {/* URL SCANNER */}
        <section className="scanner-card">

          <div className="section-heading">
            <div>
              <h2>🔍 URL Security Scanner</h2>
              <p>Enter a URL below to analyze its security risk.</p>
            </div>
          </div>

          <form onSubmit={handleScan} className="scan-form">

            <input
              type="text"
              placeholder="Enter URL (example: https://example.com)"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />

            <button type="submit" disabled={loading}>
              {loading ? 'Scanning...' : '⚡ Scan URL'}
            </button>

          </form>

          {error && (
            <div className="error-message">
              ⚠️ {error}
            </div>
          )}

          <div className="scanner-note">
            🔒 URLs are analyzed by your local security detection backend.
          </div>

        </section>

        {/* MODEL PERFORMANCE DASHBOARD */}
        <section className="dashboard-section">

          <div className="section-title">
            <h2>📊 Model Performance Dashboard</h2>
            <p>
              Random Forest machine learning model evaluation and analysis.
            </p>
          </div>

          {dashboardLoading && (
            <div className="details-card">
              Loading model performance data...
            </div>
          )}

          {dashboardError && (
            <div className="error-message">
              ⚠️ {dashboardError}
              <button
                className="dashboard-retry"
                onClick={fetchDashboardData}
              >
                Retry
              </button>
            </div>
          )}

          {evaluation && !dashboardLoading && (

            <>
              {/* PERFORMANCE METRICS */}
              <div className="metrics-grid">

                <div className="metric-card">
                  <p>Accuracy</p>
                  <h3>{evaluation.accuracy}%</h3>
                  <span>Overall Correct Predictions</span>
                </div>

                <div className="metric-card">
                  <p>Precision</p>
                  <h3>{evaluation.precision}%</h3>
                  <span>Phishing Prediction Precision</span>
                </div>

                <div className="metric-card">
                  <p>Recall</p>
                  <h3>{evaluation.recall}%</h3>
                  <span>Phishing Detection Recall</span>
                </div>

                <div className="metric-card">
                  <p>F1 Score</p>
                  <h3>{evaluation.f1_score}%</h3>
                  <span>Precision and Recall Balance</span>
                </div>

              </div>

              {/* DATASET INFORMATION */}
              <div className="dataset-grid">

                <div className="dataset-card">
                  <span>Total Records</span>
                  <strong>{evaluation.total_records}</strong>
                </div>

                <div className="dataset-card">
                  <span>Training Records</span>
                  <strong>{evaluation.training_records}</strong>
                </div>

                <div className="dataset-card">
                  <span>Testing Records</span>
                  <strong>{evaluation.testing_records}</strong>
                </div>

                <div className="dataset-card">
                  <span>Total Features</span>
                  <strong>{evaluation.total_features}</strong>
                </div>

              </div>

              {/* CONFUSION MATRIX */}
              <div className="details-card">

                <h3>Confusion Matrix</h3>

                <p>
                  Comparison between actual and predicted classifications.
                </p>

                <div className="table-container">

                  <table className="confusion-table">

                    <thead>
                      <tr>
                        <th>Actual / Predicted</th>
                        <th>Legitimate</th>
                        <th>Phishing</th>
                      </tr>
                    </thead>

                    <tbody>

                      <tr>
                        <th>Legitimate</th>
                        <td className="matrix-correct">
                          {evaluation.confusion_matrix?.[0]?.[0] ?? 0}
                        </td>
                        <td className="matrix-error">
                          {evaluation.confusion_matrix?.[0]?.[1] ?? 0}
                        </td>
                      </tr>

                      <tr>
                        <th>Phishing</th>
                        <td className="matrix-error">
                          {evaluation.confusion_matrix?.[1]?.[0] ?? 0}
                        </td>
                        <td className="matrix-correct">
                          {evaluation.confusion_matrix?.[1]?.[1] ?? 0}
                        </td>
                      </tr>

                    </tbody>

                  </table>

                </div>

              </div>

              {/* FEATURE IMPORTANCE */}
              <div className="details-card">

                <h3>🏆 Top 10 Important Features</h3>

                <p>
                  Features that contributed most to the Random Forest model.
                </p>

                <div className="feature-chart">

                  {featureImportance.map((item, index) => {

                    const percentage = Math.max(
                      0,
                      Math.min(100, item.importance * 100)
                    )

                    return (

                      <div className="feature-row" key={item.feature}>

                        <div className="feature-label">
                          <span>
                            {index + 1}. {formatFeatureName(item.feature)}
                          </span>

                          <strong>
                            {percentage.toFixed(2)}%
                          </strong>
                        </div>

                        <div className="feature-bar-background">

                          <div
                            className="feature-bar-fill"
                            style={{
                              width: `${percentage}%`
                            }}
                          ></div>

                        </div>

                      </div>

                    )
                  })}

                </div>

              </div>

              <div className="dashboard-note">
                <strong>Note:</strong> These evaluation results are based
                on {evaluation.testing_records} test records from a dataset
                of {evaluation.total_records} URLs. They do not guarantee
                the same performance on real-world URLs.
              </div>

            </>
          )}

        </section>

        {/* SCAN RESULT */}
        {result && (

          <section className="result-section">

            <div className="section-title">
              <h2>📊 Scan Analysis Result</h2>
              <p>Security analysis of the submitted URL</p>
            </div>

            <div className="result-grid">

              <div className="result-card">
                <p>Risk Score</p>

                <div className="score-number">
                  {result.riskScore ?? 0}
                  <small>/100</small>
                </div>

                <div className="score-bar">
                  <div
                    className={`score-fill ${getRiskClass(result.riskLevel)}`}
                    style={{
                      width: `${Math.min(
                        100,
                        Math.max(0, Number(result.riskScore) || 0)
                      )}%`
                    }}
                  ></div>
                </div>
              </div>

              <div className="result-card">
                <p>Risk Level</p>

                <div className={`risk-badge ${getRiskClass(result.riskLevel)}`}>
                  {result.riskLevel || 'UNKNOWN'}
                </div>

                <small>Detected security risk</small>
              </div>

              <div className="result-card">
                <p>Prediction</p>

                <h3 className="prediction">
                  {result.prediction || 'Not available'}
                </h3>

                <small>Detection result</small>
              </div>

            </div>

            {/* URL INFORMATION */}
            <div className="details-card">

              <h3>🔗 URL Information</h3>

              <p>
                <strong>Submitted URL:</strong>
                <span className="url-text">
                  {result.url || url}
                </span>
              </p>

              {result.expandedUrl && (
                <p>
                  <strong>Expanded URL:</strong>
                  <span className="url-text">
                    {result.expandedUrl}
                  </span>
                </p>
              )}

              {result.expansionStatus && (
                <p>
                  <strong>Expansion Status:</strong>
                  {result.expansionStatus}
                </p>
              )}

              <p>
                <strong>Scanned At:</strong>
                {result.scannedAt
                  ? new Date(result.scannedAt).toLocaleString()
                  : 'Just now'}
              </p>

            </div>

            {/* ML MODEL INFORMATION */}
            <div className="details-card">

              <h3>🤖 Machine Learning Analysis</h3>

              <p>
                <strong>ML Status:</strong>
                {result.mlStatus || 'Not available'}
              </p>

              <p>
                <strong>ML Model:</strong>
                {result.mlModel || 'Not available'}
              </p>

              <p>
                <strong>ML Prediction:</strong>
                {result.mlPrediction || 'Not available'}
              </p>

              <p>
                <strong>ML Confidence:</strong>
                {result.mlConfidence !== undefined &&
                result.mlConfidence !== null
                  ? `${result.mlConfidence}%`
                  : 'Not available'}
              </p>

              {result.ruleBasedScore !== undefined && (
                <p>
                  <strong>Rule-Based Score:</strong>
                  {result.ruleBasedScore}/100
                </p>
              )}

            </div>

            {/* DETECTED INDICATORS */}
            <div className="details-card">

              <h3>🚨 Detected Indicators</h3>

              {detectedIndicators.length > 0 ? (
                <ul className="analysis-list">
                  {detectedIndicators.map((item, index) => (
                    <li key={index}>
                      ⚠️ {item}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="safe-message">
                  ✅ No suspicious URL indicators detected by the available checks.
                </p>
              )}

            </div>

            {/* SECURITY EXPLANATIONS */}
            <div className="details-card">

              <h3>🧠 Security Explanations</h3>

              {securityExplanations.length > 0 ? (
                <ul className="analysis-list">
                  {securityExplanations.map((item, index) => (
                    <li key={index}>{item}</li>
                  ))}
                </ul>
              ) : (
                <p>No additional explanations available.</p>
              )}

            </div>

            {/* ML FEATURES */}
            {result.mlFeatures && (
              <div className="details-card">

                <h3>🔬 Extracted URL Features</h3>

                <div className="table-container">
                  <table>

                    <thead>
                      <tr>
                        <th>Feature</th>
                        <th>Value</th>
                      </tr>
                    </thead>

                    <tbody>
                      {Object.entries(result.mlFeatures).map(
                        ([feature, value]) => (
                          <tr key={feature}>
                            <td>{feature.replaceAll('_', ' ')}</td>
                            <td>{String(value)}</td>
                          </tr>
                        )
                      )}
                    </tbody>

                  </table>
                </div>

              </div>
            )}

            {/* RECOMMENDATION */}
            {result.recommendation && (
              <div className="recommendation-card">
                <h3>💡 Security Recommendation</h3>
                <p>{result.recommendation}</p>
              </div>
            )}

          </section>
        )}

        {/* SCAN HISTORY */}
        <section className="history-section">

          <div className="history-heading">

            <div>
              <h2>📜 Scan History</h2>
              <p>Previously analyzed URLs from the database</p>
            </div>

            <button
              className="refresh-button"
              onClick={fetchHistory}
              disabled={historyLoading}
            >
              {historyLoading ? 'Loading...' : '↻ Refresh'}
            </button>

          </div>

          {historyError && (
            <div className="error-message">
              ⚠️ Unable to load history: {historyError}
            </div>
          )}

          <div className="table-container">

            <table>

              <thead>
                <tr>
                  <th>ID</th>
                  <th>URL</th>
                  <th>Prediction</th>
                  <th>Risk Level</th>
                  <th>Score</th>
                  <th>Scanned At</th>
                </tr>
              </thead>

              <tbody>

                {history.length > 0 ? (
                  history.map((item, index) => (
                    <tr key={item.id ?? index}>

                      <td>#{item.id ?? '-'}</td>

                      <td className="table-url">
                        {item.url || item.scannedUrl || '-'}
                      </td>

                      <td>{item.prediction || '-'}</td>

                      <td>
                        <span
                          className={`table-badge ${getRiskClass(item.riskLevel)}`}
                        >
                                                    {item.riskLevel || 'UNKNOWN'}
                        </span>
                      </td>

                      <td>{item.riskScore ?? item.score ?? '-'}</td>

                      <td>
                        {item.scannedAt
                          ? new Date(item.scannedAt).toLocaleString()
                          : '-'}
                      </td>

                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan="6" className="empty-history">
                      No scan history available.
                    </td>
                  </tr>
                )}

              </tbody>
            </table>

          </div>

        </section>

      </main>

      <footer>
        <p>Smart URL Phishing Detection System</p>
        <p>AI-Powered Security Analysis</p>
      </footer>

    </div>
  )
}

export default App