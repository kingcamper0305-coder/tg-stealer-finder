/**
 * TG Stealer Finder - Cloudflare Worker
 * Searches GitHub for Telegram stealer/grabber malware repositories
 */

// Known indicators of Telegram stealers
const STEALER_SIGNATURES = {
  code_patterns: [
    "api.telegram.org/bot",
    "sendMessage.*chat_id",
    "sendDocument.*chat_id",
    "bot.telegram",
    "telebot",
    "python-telegram-bot",
    "telethon",
  ],
  keyword_combos: [
    ["telegram", "steal"],
    ["telegram", "grabber"],
    ["telegram", "exfil"],
    ["tg", "steal"],
    ["bot", "token", "grab"],
    ["telegram", "cookie", "password"],
    ["telegram", "wallet", "grab"],
    ["telegram", "session", "steal"],
    ["stealer", "telegram"],
    ["grabber", "tg"],
  ],
  suspicious_files: [
    "stealer",
    "grabber",
    "uploader",
    "collector",
    "injector",
  ],
};

// Search queries for GitHub
const SEARCH_QUERIES = [
  "telegram stealer language:python",
  "telegram grabber password",
  "tg steal cookies wallet",
  "telegram bot token grabber",
  "api.telegram.org sendDocument password",
  "stealer telegram browser cookies",
  "grabber telegram credentials",
  "tg session stealer",
  "telegram exfiltration stealer",
  "bot telegram keylogger stealer",
];

/**
 * Search GitHub repositories
 */
async function searchRepos(query, page = 1, perPage = 30, token) {
  const url = new URL("https://api.github.com/search/repositories");
  url.searchParams.set("q", query);
  url.searchParams.set("sort", "updated");
  url.searchParams.set("order", "desc");
  url.searchParams.set("page", page);
  url.searchParams.set("per_page", perPage);

  const headers = {
    "Accept": "application/vnd.github.v3+json",
    "User-Agent": "TG-Stealer-Finder/1.0",
  };
  if (token) headers["Authorization"] = `token ${token}`;

  const resp = await fetch(url.toString(), { headers });
  if (!resp.ok) {
    const err = await resp.text();
    throw new Error(`GitHub API error ${resp.status}: ${err}`);
  }
  return resp.json();
}

/**
 * Search GitHub code
 */
async function searchCode(query, page = 1, perPage = 30, token) {
  const url = new URL("https://api.github.com/search/code");
  url.searchParams.set("q", query);
  url.searchParams.set("page", page);
  url.searchParams.set("per_page", perPage);

  const headers = {
    "Accept": "application/vnd.github.v3+json",
    "User-Agent": "TG-Stealer-Finder/1.0",
  };
  if (token) headers["Authorization"] = `token ${token}`;

  const resp = await fetch(url.toString(), { headers });
  if (!resp.ok) {
    const err = await resp.text();
    throw new Error(`GitHub code search error ${resp.status}: ${err}`);
  }
  return resp.json();
}

/**
 * Score a repository for stealer likelihood
 */
function scoreRepo(repo) {
  let score = 0;
  const indicators = [];
  const text = [
    repo.name,
    repo.description || "",
    repo.topics?.join(" ") || "",
  ].join(" ").toLowerCase();

  // Check name/description for stealer keywords
  for (const [a, b] of STEALER_SIGNATURES.keyword_combos) {
    if (text.includes(a) && text.includes(b)) {
      score += 30;
      indicators.push(`keyword: ${a}+${b}`);
    }
  }

  // Suspicious file names in repo name
  for (const pattern of STEALER_SIGNATURES.suspicious_files) {
    if (text.includes(pattern)) {
      score += 15;
      indicators.push(`suspicious: ${pattern}`);
    }
  }

  // Telegram-specific terms
  if (text.includes("telegram") && (text.includes("steal") || text.includes("grab") || text.includes("exfil"))) {
    score += 40;
    indicators.push("telegram+steal combo");
  }

  // Recently created + few stars = more suspicious
  const createdDays = (Date.now() - new Date(repo.created_at).getTime()) / 86400000;
  if (createdDays < 90 && repo.stargazers_count < 5) {
    score += 10;
    indicators.push("new+low stars");
  }

  // Fork with modifications
  if (repo.fork) {
    score += 5;
    indicators.push("fork");
  }

  return {
    score: Math.min(score, 100),
    risk: score >= 50 ? "HIGH" : score >= 25 ? "MEDIUM" : "LOW",
    indicators: [...new Set(indicators)],
  };
}

/**
 * HTML UI
 */
function renderUI(results = null, error = null) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>🔍 TG Stealer Finder</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { 
      font-family: 'SF Mono', 'Fira Code', monospace; 
      background: #0a0a0a; color: #00ff41; 
      min-height: 100vh; padding: 2rem;
    }
    .container { max-width: 1200px; margin: 0 auto; }
    h1 { 
      font-size: 2rem; margin-bottom: 0.5rem;
      text-shadow: 0 0 10px rgba(0,255,65,0.5);
    }
    .subtitle { color: #666; margin-bottom: 2rem; font-size: 0.85rem; }
    .controls { display: flex; gap: 1rem; margin-bottom: 2rem; flex-wrap: wrap; }
    select, button { 
      background: #111; border: 1px solid #00ff41; color: #00ff41;
      padding: 0.6rem 1.2rem; font-family: inherit; font-size: 0.9rem;
      cursor: pointer; border-radius: 4px;
    }
    button:hover { background: #00ff41; color: #0a0a0a; }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    .status { color: #888; margin-bottom: 1rem; font-size: 0.85rem; }
    .error { color: #ff4444; padding: 1rem; border: 1px solid #ff4444; border-radius: 4px; margin-bottom: 1rem; }
    .results { display: flex; flex-direction: column; gap: 1rem; }
    .repo-card {
      background: #111; border: 1px solid #222; border-radius: 6px;
      padding: 1.2rem; transition: border-color 0.2s;
    }
    .repo-card:hover { border-color: #00ff41; }
    .repo-card.HIGH { border-left: 4px solid #ff4444; }
    .repo-card.MEDIUM { border-left: 4px solid #ffaa00; }
    .repo-card.LOW { border-left: 4px solid #4488ff; }
    .repo-name { font-size: 1.1rem; }
    .repo-name a { color: #00ff41; text-decoration: none; }
    .repo-name a:hover { text-decoration: underline; }
    .repo-desc { color: #888; margin: 0.5rem 0; font-size: 0.85rem; }
    .meta { display: flex; gap: 1.5rem; color: #666; font-size: 0.8rem; margin-top: 0.5rem; flex-wrap: wrap; }
    .risk-badge {
      display: inline-block; padding: 0.2rem 0.6rem; border-radius: 3px;
      font-size: 0.75rem; font-weight: bold;
    }
    .risk-badge.HIGH { background: #ff444433; color: #ff4444; }
    .risk-badge.MEDIUM { background: #ffaa0033; color: #ffaa00; }
    .risk-badge.LOW { background: #4488ff33; color: #4488ff; }
    .indicators { color: #666; font-size: 0.75rem; margin-top: 0.3rem; }
    .empty { text-align: center; color: #444; padding: 3rem; }
  </style>
</head>
<body>
  <div class="container">
    <h1>🔍 TG Stealer Finder</h1>
    <p class="subtitle">Scan GitHub for Telegram stealer / grabber malware repos</p>
    
    <div class="controls">
      <select id="mode">
        <option value="repos">Search Repositories</option>
        <option value="code">Search Code</option>
        <option value="scan">Full Scan (all queries)</option>
      </select>
      <input type="text" id="query" placeholder="Custom query (optional)" 
        style="background:#111;border:1px solid #00ff41;color:#00ff41;padding:0.6rem 1rem;font-family:inherit;font-size:0.9rem;flex:1;min-width:200px;border-radius:4px;">
      <button onclick="runSearch()">⚡ Scan</button>
    </div>
    
    <div id="status" class="status"></div>
    <div id="error"></div>
    <div id="results" class="results">
      <div class="empty">Hit scan to start hunting 🔎</div>
    </div>
  </div>

  <script>
    async function runSearch() {
      const mode = document.getElementById('mode').value;
      const query = document.getElementById('query').value;
      const btn = document.querySelector('button');
      const status = document.getElementById('status');
      const errorDiv = document.getElementById('error');
      const resultsDiv = document.getElementById('results');
      
      btn.disabled = true;
      status.textContent = 'Scanning GitHub...';
      errorDiv.innerHTML = '';
      resultsDiv.innerHTML = '';

      try {
        const params = new URLSearchParams({ mode });
        if (query) params.set('q', query);
        
        const resp = await fetch('/api/search?' + params);
        const data = await resp.json();
        
        if (data.error) {
          errorDiv.innerHTML = '<div class="error">⚠️ ' + data.error + '</div>';
        }
        
        status.textContent = \`Found \${data.results?.length || 0} results\`;
        
        if (!data.results?.length) {
          resultsDiv.innerHTML = '<div class="empty">No results found</div>';
          return;
        }

        resultsDiv.innerHTML = data.results.map(r => \`
          <div class="repo-card \${r.risk}">
            <div class="repo-name">
              <span class="risk-badge \${r.risk}">\${r.risk}</span>
              <a href="\${r.url}" target="_blank">\${r.full_name}</a>
            </div>
            \${r.description ? \`<div class="repo-desc">\${r.description}</div>\` : ''}
            <div class="indicators">\${r.indicators?.map(i => '🔴 ' + i).join(' &nbsp; ') || ''}</div>
            <div class="meta">
              <span>⭐ \${r.stars}</span>
              <span>🍴 \${r.forks}</span>
              <span>📝 \${r.language || 'N/A'}</span>
              <span>📅 \${r.created?.split('T')[0]}</span>
              <span>Score: \${r.score}/100</span>
            </div>
          </div>
        \`).join('');
      } catch (e) {
        errorDiv.innerHTML = '<div class="error">⚠️ ' + e.message + '</div>';
      } finally {
        btn.disabled = false;
      }
    }
  </script>
</body>
</html>`;
}

/**
 * Worker fetch handler
 */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const token = env.GITHUB_TOKEN || null;

    // API endpoint
    if (url.pathname === "/api/search") {
      const mode = url.searchParams.get("mode") || "repos";
      const customQuery = url.searchParams.get("q");

      try {
        let results = [];

        if (mode === "code" && customQuery) {
          const data = await searchCode(customQuery, 1, 30, token);
          results = data.items?.map(item => ({
            full_name: item.repository.full_name,
            url: item.html_url,
            description: item.repository.description,
            stars: item.repository.stargazers_count || 0,
            forks: item.repository.forks_count || 0,
            language: item.repository.language,
            created: item.repository.created_at,
            score: 0,
            risk: "LOW",
            indicators: ["code match"],
          })) || [];
        } else if (mode === "scan") {
          // Full scan across all queries — deduplicate by repo
          const seen = new Set();
          for (const q of SEARCH_QUERIES) {
            try {
              const data = await searchRepos(q, 1, 30, token);
              for (const repo of data.items || []) {
                if (seen.has(repo.full_name)) continue;
                seen.add(repo.full_name);
                const scored = scoreRepo(repo);
                if (scored.score >= 15) {
                  results.push({
                    full_name: repo.full_name,
                    url: repo.html_url,
                    description: repo.description,
                    stars: repo.stargazers_count,
                    forks: repo.forks_count,
                    language: repo.language,
                    created: repo.created_at,
                    ...scored,
                  });
                }
              }
              // Rate limit: small delay between queries
              await new Promise(r => setTimeout(r, 1000));
            } catch (e) {
              // Skip failed queries (rate limit etc)
              continue;
            }
          }
          results.sort((a, b) => b.score - a.score);
        } else {
          // Single repo search
          const query = customQuery || SEARCH_QUERIES[0];
          const data = await searchRepos(query, 1, 30, token);
          results = data.items?.map(repo => {
            const scored = scoreRepo(repo);
            return {
              full_name: repo.full_name,
              url: repo.html_url,
              description: repo.description,
              stars: repo.stargazers_count,
              forks: repo.forks_count,
              language: repo.language,
              created: repo.created_at,
              ...scored,
            };
          }) || [];
          results.sort((a, b) => b.score - a.score);
        }

        return new Response(JSON.stringify({ count: results.length, results }), {
          headers: { "Content-Type": "application/json" },
        });
      } catch (e) {
        return new Response(JSON.stringify({ error: e.message, results: [] }), {
          status: 500,
          headers: { "Content-Type": "application/json" },
        });
      }
    }

    // UI
    return new Response(renderUI(), {
      headers: { "Content-Type": "text/html" },
    });
  },
};
