const linkForm = document.querySelector("#lien-form");
const messageForm = document.querySelector("#message-form");
const linkInput = document.querySelector("#lien");
const messageInput = document.querySelector("#message");
const statusElement = document.querySelector("#analyse-status");
const resultsElement = document.querySelector("#analyse-details");

const maxMessageUrls = 3;

function setStatus(message) {
  statusElement.textContent = message;
}

function clearResults(message) {
  resultsElement.replaceChildren();
  setStatus(message);
}

function addResult(title, description) {
  const item = document.createElement("li");
  const heading = document.createElement("strong");
  const detail = document.createElement("p");

  heading.textContent = title;
  detail.textContent = description;
  item.append(heading, detail);
  resultsElement.append(item);
  return item;
}

function extractUrls(text) {
  const matches = text.match(/https?:\/\/[^\s<>"']+/giu) || [];
  return [...new Set(matches.map((value) => value.replace(/[),.;!?]+$/u, "")))];
}

function checkMessageLocally(text) {
  const normalized = text.normalize("NFD").replace(/[\u0300-\u036f]/gu, "").toLowerCase();
  const signs = [
    ["Message pressant", /\b(urgent|immediat|derniere chance|sous 24 heures|compte suspendu)\b/u],
    ["Demande d’informations personnelles", /\b(mot de passe|identifiant|code de verification|coordonnees bancaires)\b/u],
    ["Demande d’argent ou de paiement", /\b(paiement|payer|virement|carte bancaire|remboursement|frais)\b/u],
  ];
  const found = signs.filter(([, pattern]) => pattern.test(normalized)).map(([label]) => label);

  return found.length
    ? `Indices à vérifier : ${found.join(", ")}. Ce repérage est indicatif, pas une preuve d’arnaque.`
    : "Aucun indice courant repéré automatiquement. Cela ne garantit pas que le message est sûr.";
}

async function requestApi(path, options) {
  if (window.location.protocol === "file:") {
    throw new Error("Tu as ouvert index.html directement. Démarre le serveur avec « node server.js », puis ouvre http://127.0.0.1:3000.");
  }

  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new Error("Impossible de joindre le serveur local. Vérifie que Node.js est installé et que « node server.js » est lancé.");
  }

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || "L’analyse a échoué. Réessayez plus tard.");
  }
  return data;
}

function addVirusTotalLink(item, reportUrl) {
  const link = document.createElement("a");
  link.href = reportUrl;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.textContent = "Voir le rapport VirusTotal";
  item.append(link);
}

function displayAnalysis(item, analysis) {
  const existingStatus = item.querySelector(".analysis-status");
  const pendingMessage = item.querySelector(".analysis-pending");
  const counts = analysis.stats;

  if (existingStatus) {
    existingStatus.remove();
  }
  if (pendingMessage) {
    pendingMessage.remove();
  }

  const result = document.createElement("p");
  result.className = "analysis-status";
  if (analysis.status !== "completed" || !counts) {
    result.textContent = "Analyse encore en cours chez VirusTotal.";
    item.append(result);
    return false;
  }

  const malicious = Number(counts.malicious || 0);
  const suspicious = Number(counts.suspicious || 0);
  const harmless = Number(counts.harmless || 0);
  const undetected = Number(counts.undetected || 0);

  if (malicious > 0 || suspicious > 0) {
    result.textContent = `Alerte : ${malicious} détection(s) malveillante(s), ${suspicious} suspecte(s).`;
  } else {
    result.textContent = "Aucune détection malveillante ou suspecte dans ce rapport. Ce n’est pas une garantie de sécurité.";
  }

  const countsLine = document.createElement("p");
  countsLine.textContent = `Résultats des moteurs : ${malicious} malveillant(s), ${suspicious} suspect(s), ${harmless} sans détection, ${undetected} non détecté(s).`;
  item.append(result, countsLine);
  return true;
}

async function scanUrl(url) {
  const item = addResult(url, "Envoi de l’URL à VirusTotal…");
  const detail = item.querySelector("p");
  detail.className = "analysis-pending";

  try {
    const scan = await requestApi("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    detail.textContent = "Demande envoyée. Récupérez le résultat quand l’analyse sera terminée.";
    addVirusTotalLink(item, scan.reportUrl);
    const refreshButton = document.createElement("button");
    refreshButton.type = "button";
    refreshButton.textContent = "Récupérer le résultat";
    refreshButton.addEventListener("click", async () => {
      refreshButton.disabled = true;
      refreshButton.textContent = "Vérification…";
      try {
        const analysis = await requestApi(`/api/analysis/${encodeURIComponent(scan.analysisId)}`);
        if (displayAnalysis(item, analysis)) {
          refreshButton.remove();
        } else {
          refreshButton.disabled = false;
          refreshButton.textContent = "Récupérer le résultat";
        }
      } catch (error) {
        detail.textContent = error.message;
        refreshButton.disabled = false;
        refreshButton.textContent = "Réessayer";
      }
    });
    item.append(refreshButton);
    return true;
  } catch (error) {
    detail.textContent = error.message;
    return false;
  }
}

async function runFormAction(form, action) {
  if (!form.reportValidity()) {
    return;
  }

  const button = form.querySelector("button");
  button.disabled = true;
  try {
    await action();
  } finally {
    button.disabled = false;
  }
}

linkForm.querySelector("button").addEventListener("click", () => runFormAction(linkForm, async () => {
  clearResults("Analyse du lien en cours…");
  const submitted = await scanUrl(linkInput.value.trim());
  setStatus(submitted
    ? "Demande envoyée. Consultez les résultats ci-dessous."
    : "L’envoi a échoué. Consultez le détail ci-dessous.");
}));

messageForm.querySelector("button").addEventListener("click", () => runFormAction(messageForm, async () => {
  clearResults("Analyse du message en cours…");
  addResult("Analyse locale du message", checkMessageLocally(messageInput.value));

  const urls = extractUrls(messageInput.value);
  if (urls.length === 0) {
    setStatus("Analyse terminée. Le texte n’a pas été transmis au serveur.");
    return;
  }

  setStatus("Analyse du message et des liens détectés en cours…");
  let allLinksSubmitted = urls.length <= maxMessageUrls;
  for (const url of urls.slice(0, maxMessageUrls)) {
    if (!await scanUrl(url)) {
      allLinksSubmitted = false;
    }
  }

  if (urls.length > maxMessageUrls) {
    addResult("Liens supplémentaires non analysés", `${urls.length - maxMessageUrls} lien(s) dépassent la limite de ${maxMessageUrls} par message. Collez-les séparément pour les vérifier.`);
  }
  setStatus(allLinksSubmitted
    ? "Demandes envoyées. Le texte du message est resté dans votre navigateur."
    : "Analyse partielle : consultez les détails ci-dessous. Le texte du message est resté dans votre navigateur.");
}));
