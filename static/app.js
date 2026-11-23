/* Plain JavaScript for the challenge index page. No frameworks, no build step. */

async function loadMeta() {
  try {
    const response = await fetch("/api/meta");
    const meta = await response.json();
    const badge = document.getElementById("mode-badge");
    badge.textContent = meta.mode;
    badge.classList.add(meta.mode === "secure" ? "secure" : "vulnerable");
  } catch (error) {
    document.getElementById("mode-badge").textContent = "unreachable";
  }
}

function cell(text) {
  const td = document.createElement("td");
  td.textContent = text;
  return td;
}

async function loadChallenges() {
  const tbody = document.getElementById("challenge-rows");
  try {
    const response = await fetch("/api/challenges");
    const challenges = await response.json();
    tbody.innerHTML = "";
    for (const challenge of challenges) {
      const tr = document.createElement("tr");

      tr.appendChild(cell(String(challenge.id)));
      tr.appendChild(cell(challenge.title));
      tr.appendChild(cell(challenge.category));
      tr.appendChild(cell(challenge.vulnerable_endpoint));

      const modeCell = document.createElement("td");
      const modeBadge = document.createElement("span");
      modeBadge.textContent = challenge.mode;
      modeBadge.className = "badge " + (challenge.mode === "secure" ? "secure" : "vulnerable");
      modeCell.appendChild(modeBadge);
      tr.appendChild(modeCell);

      const docCell = document.createElement("td");
      const link = document.createElement("a");
      link.href = challenge.docs;
      link.textContent = "walkthrough";
      docCell.appendChild(link);
      tr.appendChild(docCell);

      tbody.appendChild(tr);
    }
  } catch (error) {
    tbody.innerHTML = "";
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.textContent = "Could not load challenges: " + error;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
}

loadMeta();
loadChallenges();
