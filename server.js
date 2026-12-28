const express = require("express");
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Server } = require("socket.io");
const { Pool } = require("pg");

const USE_DB = Boolean(process.env.DATABASE_URL);
const pool = USE_DB
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false }
    })
  : null;

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: true,
    credentials: true
  }
});

// Korisno kad aplikacija radi iza reverse proxyja (Nginx / Apache) s HTTPS-om
app.set("trust proxy", 1);
app.use(express.static("public"));

const DATA_FILE = path.join(__dirname, "rc-data.json");
const DATA_TEMP_FILE = path.join(__dirname, "rc-data.json.tmp");
const rooms = {};
const socketProfiles = {}; // socketId -> { playerId, username, nickname, isAuthenticated }
const disconnectGraceTimers = {}; // key: `${roomCode}:${playerId}` -> { timeout, interval, endsAt, roomCode, playerId }

const SUITS = ["♠", "♥", "♦", "♣"];
const RANKS = ["A", "2", "3", "4", "5", "6", "7", "8", "9", "10", "J", "Q", "K"];
const AVATARS = ["🦊", "🐺", "🦁", "🦉"];
const AI_AVATARS = ["🤖", "👾", "🦾"];
const ALLOWED_THRESHOLDS = [-100, -200, -300, -400, -500];
const ROOM_CREATE_COST_RC = 100;
const STARTING_RC = 500;
const TURN_SECONDS = 30;
const DISCONNECT_GRACE_SECONDS = 45;

function loadPersistentData() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const raw = fs.readFileSync(DATA_FILE, "utf8");
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") {
        return {
          accounts: parsed.accounts && typeof parsed.accounts === "object" ? parsed.accounts : {},
          credentials: parsed.credentials && typeof parsed.credentials === "object" ? parsed.credentials : {}
        };
      }
    }
  } catch (err) {
    console.error("Greška pri čitanju rc-data.json:", err.message);
  }
  return { accounts: {}, credentials: {} };
}

let persistentStore = loadPersistentData();
let saveTimer = null;

async function initDbAndLoad() {
  if (!USE_DB) return;
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS app_state (
        id INTEGER PRIMARY KEY,
        data JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);
    const res = await pool.query("SELECT data FROM app_state WHERE id = 1");
    if (res.rows.length > 0 && res.rows[0].data) {
      const parsed = res.rows[0].data;
      persistentStore = {
        accounts: parsed.accounts && typeof parsed.accounts === "object" ? parsed.accounts : {},
        credentials: parsed.credentials && typeof parsed.credentials === "object" ? parsed.credentials : {}
      };
      console.log("Podaci uspješno učitani iz Neon PostgreSQL baze!");
    } else {
      await savePersistentDataNow();
      console.log("Inicijaliziran prazan spremnik u Neon PostgreSQL bazi.");
    }
  } catch (err) {
    console.error("Greška pri spajanju na PostgreSQL:", err.message);
  }
}

async function savePersistentDataNow() {
  if (USE_DB) {
    try {
      await pool.query(
        `
          INSERT INTO app_state (id, data, updated_at)
          VALUES (1, $1::jsonb, NOW())
          ON CONFLICT (id)
          DO UPDATE SET data = EXCLUDED.data, updated_at = NOW();
        `,
        [JSON.stringify(persistentStore)]
      );
    } catch (err) {
      console.error("Greška pri spremanju u PostgreSQL:", err.message);
    }
    return;
  }

  try {
    const serialized = JSON.stringify(persistentStore, null, 2);
    fs.writeFileSync(DATA_TEMP_FILE, serialized, "utf8");
    fs.renameSync(DATA_TEMP_FILE, DATA_FILE);
  } catch (err) {
    console.error("Greška pri spremanju rc-data.json:", err.message);
  }
}

function scheduleSavePersistentData() {
  if (saveTimer) clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    saveTimer = null;
    savePersistentDataNow();
  }, 150);
}

function sanitizePlayerId(rawId) {
  const clean = String(rawId || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 48);
  return clean || null;
}

function sanitizeUsername(rawUser) {
  const clean = String(rawUser || "")
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, "")
    .slice(0, 20);
  return clean.length >= 3 ? clean : null;
}

function sanitizeNickname(rawName, fallback = "Igrač") {
  const clean = String(rawName || "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 18);
  return clean || fallback;
}

function hashPassword(password, saltHex = null) {
  const salt = saltHex || crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== "string" || !storedHash.includes(":")) {
    return false;
  }
  const [salt, keyHex] = storedHash.split(":");
  const keyBuf = Buffer.from(keyHex, "hex");
  const derivedBuf = crypto.scryptSync(String(password), salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

function issueSessionToken(username) {
  const token = crypto.randomBytes(24).toString("hex");
  const cred = persistentStore.credentials[username];
  if (!cred) return null;
  cred.tokens = Array.isArray(cred.tokens) ? cred.tokens.slice(-4) : [];
  cred.tokens.push(token);
  scheduleSavePersistentData();
  return token;
}

function findUserByToken(token) {
  if (!token || typeof token !== "string") return null;
  for (const [username, cred] of Object.entries(persistentStore.credentials || {})) {
    if (cred && Array.isArray(cred.tokens) && cred.tokens.includes(token)) {
      return username;
    }
  }
  return null;
}

function getOrCreateAccount(playerId, nicknameHint = null) {
  const pid = sanitizePlayerId(playerId) || "guest-default";
  if (!persistentStore.accounts[pid]) {
    persistentStore.accounts[pid] = {
      rc: STARTING_RC,
      nickname: sanitizeNickname(nicknameHint, "Igrač"),
      wins: 0,
      gamesPlayed: 0,
      bestScore: null
    };
    scheduleSavePersistentData();
  } else if (nicknameHint) {
    const cleanNick = sanitizeNickname(nicknameHint, persistentStore.accounts[pid].nickname);
    if (cleanNick !== persistentStore.accounts[pid].nickname) {
      persistentStore.accounts[pid].nickname = cleanNick;
      scheduleSavePersistentData();
    }
  }
  return persistentStore.accounts[pid];
}

function getProfile(socketId) {
  if (!socketProfiles[socketId]) {
    const fallbackId = `guest-${socketId.slice(0, 8)}`;
    getOrCreateAccount(fallbackId, "Gost");
    socketProfiles[socketId] = {
      playerId: fallbackId,
      username: null,
      nickname: persistentStore.accounts[fallbackId].nickname,
      isAuthenticated: false
    };
  }
  return socketProfiles[socketId];
}

function getBalance(socketId) {
  const prof = getProfile(socketId);
  const acc = getOrCreateAccount(prof.playerId, prof.nickname);
  return typeof acc.rc === "number" ? acc.rc : STARTING_RC;
}

function addBalance(socketId, delta) {
  const prof = getProfile(socketId);
  const acc = getOrCreateAccount(prof.playerId, prof.nickname);
  const next = Math.max(0, (typeof acc.rc === "number" ? acc.rc : STARTING_RC) + Number(delta || 0));
  acc.rc = next;
  scheduleSavePersistentData();
  return next;
}

function recordMatchStats(socketId, { won, finalScore }) {
  if (!socketId || isPresetBotId(socketId)) return;
  const prof = getProfile(socketId);
  const acc = getOrCreateAccount(prof.playerId, prof.nickname);
  acc.gamesPlayed = (acc.gamesPlayed || 0) + 1;
  if (won) acc.wins = (acc.wins || 0) + 1;
  if (typeof finalScore === "number") {
    if (typeof acc.bestScore !== "number" || finalScore < acc.bestScore) {
      acc.bestScore = finalScore;
    }
  }
  scheduleSavePersistentData();
}

function emitWallet(socketId) {
  if (!socketId || isPresetBotId(socketId)) return;
  const prof = getProfile(socketId);
  const acc = getOrCreateAccount(prof.playerId, prof.nickname);
  io.to(socketId).emit("walletUpdate", {
    playerId: prof.playerId,
    username: prof.username || null,
    nickname: acc.nickname,
    isAuthenticated: !!prof.isAuthenticated,
    rc: acc.rc,
    wins: acc.wins || 0,
    gamesPlayed: acc.gamesPlayed || 0,
    bestScore: acc.bestScore,
    roomCostRc: ROOM_CREATE_COST_RC
  });
}

function getGraceKey(code, playerId) {
  return `${code}:${playerId}`;
}

function clearDisconnectGrace(code, playerId) {
  const key = getGraceKey(code, playerId);
  const entry = disconnectGraceTimers[key];
  if (!entry) return;
  if (entry.interval) clearInterval(entry.interval);
  if (entry.timeout) clearTimeout(entry.timeout);
  delete disconnectGraceTimers[key];
}

function clearRoomDisconnectGraces(code) {
  const prefix = `${code}:`;
  for (const key of Object.keys(disconnectGraceTimers)) {
    if (key.startsWith(prefix)) {
      const entry = disconnectGraceTimers[key];
      if (entry.interval) clearInterval(entry.interval);
      if (entry.timeout) clearTimeout(entry.timeout);
      delete disconnectGraceTimers[key];
    }
  }
}

function hasActiveDisconnectGrace(code) {
  const prefix = `${code}:`;
  return Object.keys(disconnectGraceTimers).some((k) => k.startsWith(prefix));
}

function remapPlayerIdInRoom(room, oldId, newId) {
  if (oldId === newId) return;
  room.players = room.players.map((id) => (id === oldId ? newId : id));
  if (room.host === oldId) room.host = newId;
  if (room.currentTurnIndex < 0) room.currentTurnIndex = 0;

  if (Object.prototype.hasOwnProperty.call(room.hands, oldId)) {
    room.hands[newId] = room.hands[oldId];
    delete room.hands[oldId];
  }
  if (Object.prototype.hasOwnProperty.call(room.opened, oldId)) {
    room.opened[newId] = room.opened[oldId];
    delete room.opened[oldId];
  }
  if (Object.prototype.hasOwnProperty.call(room.ready, oldId)) {
    room.ready[newId] = room.ready[oldId];
    delete room.ready[oldId];
  }
  if (Object.prototype.hasOwnProperty.call(room.scores, oldId)) {
    room.scores[newId] = room.scores[oldId];
    delete room.scores[oldId];
  }
  if (room.playerAccounts) {
    for (const [pid, sid] of Object.entries(room.playerAccounts)) {
      if (sid === oldId) room.playerAccounts[pid] = newId;
    }
  }
  if (room.handCardTakenBy === oldId) room.handCardTakenBy = newId;
  if (room.discardTakenMustOpenId === oldId) room.discardTakenMustOpenId = newId;
  if (room.handNoPickupPlayers && Object.prototype.hasOwnProperty.call(room.handNoPickupPlayers, oldId)) {
    room.handNoPickupPlayers[newId] = room.handNoPickupPlayers[oldId];
    delete room.handNoPickupPlayers[oldId];
  }
  if (room.handFailedPlayers && Object.prototype.hasOwnProperty.call(room.handFailedPlayers, oldId)) {
    room.handFailedPlayers[newId] = room.handFailedPlayers[oldId];
    delete room.handFailedPlayers[oldId];
  }
  if (room.matchDecisionVotes && Object.prototype.hasOwnProperty.call(room.matchDecisionVotes, oldId)) {
    room.matchDecisionVotes[newId] = room.matchDecisionVotes[oldId];
    delete room.matchDecisionVotes[oldId];
  }
  for (const m of room.melds || []) {
    if (m.ownerId === oldId) m.ownerId = newId;
  }
}

function awardWinByForfeit(code, room, winnerSocketId, forfeitedPlayerId) {
  if (!rooms[code] || !room.gameStarted || room.awaitingMatchDecision) return;
  clearTimers(room);
  clearRoomDisconnectGraces(code);

  const threshold = normalizeThreshold(room.loseThreshold);
  const updatedInfo = getPlayersInfo(room);
  const winnerInfo = updatedInfo.find((p) => p.id === winnerSocketId) || updatedInfo[0];
  if (!winnerInfo) return;

  const rewardRc = isAiPlayer(room, winnerInfo.id) ? 0 : Math.abs(threshold);
  if (!isAiPlayer(room, winnerInfo.id)) {
    addBalance(winnerInfo.id, rewardRc);
    recordMatchStats(winnerInfo.id, {
      won: true,
      finalScore: room.scores[winnerInfo.id] ?? 0
    });
    emitWallet(winnerInfo.id);
  }

  const rcRewards = { [winnerInfo.id]: rewardRc };
  const standings = [
    {
      place: 1,
      id: winnerInfo.id,
      name: winnerInfo.name,
      avatar: winnerInfo.avatar,
      isAI: winnerInfo.isAI,
      score: room.scores[winnerInfo.id] ?? 0,
      rewardRc
    }
  ];

  room.awaitingMatchDecision = true;
  room.matchDecisionVotes = {};

  io.to(code).emit("onlineMatchEnded", {
    reason: "disconnect_forfeit",
    forfeitedPlayerId,
    roundNumber: room.roundNumber || 1,
    modeType: "forfeit",
    loseThreshold: threshold,
    scores: room.scores,
    roundHistory: room.roundHistory || [],
    winnerId: winnerInfo.id,
    winnerName: winnerInfo.name,
    loserIds: forfeitedPlayerId ? [forfeitedPlayerId] : [],
    rcRewards,
    standings,
    players: updatedInfo
  });
  publishState(code, room);
}

function tryReconnectPlayerToRoom(socket, playerId) {
  const pid = sanitizePlayerId(playerId);
  if (!pid) return false;

  for (const [code, room] of Object.entries(rooms)) {
    if (!room || room.isAiRoom || !room.gameStarted || room.awaitingMatchDecision) continue;

    let savedSocketId = room.playerAccounts && room.playerAccounts[pid];
    if (!savedSocketId) {
      const prefix = `${code}:`;
      const matchingKey = Object.keys(disconnectGraceTimers).find((k) => k.startsWith(prefix));
      if (matchingKey) {
        savedSocketId = disconnectGraceTimers[matchingKey].playerId;
      }
    }

    const graceKey = savedSocketId ? getGraceKey(code, savedSocketId) : null;
    const graceEntry = graceKey ? disconnectGraceTimers[graceKey] : null;

    if (graceEntry && savedSocketId) {
      clearDisconnectGrace(code, savedSocketId);
      remapPlayerIdInRoom(room, savedSocketId, socket.id);
      room.playerAccounts = room.playerAccounts || {};
      room.playerAccounts[pid] = socket.id;

      socket.data.roomCode = code;
      socket.join(code);

socket.emit("roomJoined", code);
      sendHand(room, socket.id);
      socket.emit("onlineGameStarted", {
        playerCount: room.players.length,
        isAiRoom: false,
        loseThreshold: room.loseThreshold
      });
      io.to(code).emit("onlineReconnectSuccess", {
        playerId: socket.id,
        reconnectedPlayerId: pid
      });
      publishState(code, room);
      startTurnTimer(code, room);
      return true;
    }
  }
  return false;
}

function refreshRoomForSocket(socket) {
  const code = socket.data.roomCode;
  if (code && rooms[code]) {
    const room = rooms[code];
    if (!room.gameStarted) publishRoomLobby(code, room);
    else publishState(code, room);
  }
}

function isPresetBotId(id) {
  return typeof id === "string" && id.startsWith("bot-");
}

function getPlacementReward(threshold, placeZeroBased) {
  const sessionSize = Math.abs(normalizeThreshold(threshold));
  const multipliers = [1.0, 0.6, 0.4, 0.2];
  const mult = multipliers[placeZeroBased] ?? 0;
  return Math.round(sessionSize * mult);
}

function normalizeThreshold(val) {
  const num = Number(val);
  return ALLOWED_THRESHOLDS.includes(num) ? num : -100;
}

function createDeck() {
  const deck = [];
  for (let pack = 0; pack < 2; pack++) {
    for (const suit of SUITS) {
      for (const rank of RANKS) {
        deck.push({ id: `${pack}-${suit}-${rank}`, suit, rank });
      }
    }
    deck.push({ id: `${pack}-joker-1`, suit: "JOKER", rank: "JOKER" });
    deck.push({ id: `${pack}-joker-2`, suit: "JOKER", rank: "JOKER" });
  }

  for (let i = deck.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [deck[i], deck[j]] = [deck[j], deck[i]];
  }
  return deck;
}

function baseCardPoints(card, isAceLowInSeq = false) {
  if (!card) return 0;
  if (card.suit === "JOKER") return 20;
  if (card.rank === "A") return isAceLowInSeq ? 1 : 10;
  if (["10", "J", "Q", "K"].includes(card.rank)) return 10;
  return Number(card.rank);
}

function handRemainingPoints(cards) {
  if (!Array.isArray(cards)) return 0;
  return cards.reduce((sum, c) => sum + baseCardPoints(c, false), 0);
}

function rankToSeqVal(rank, aceHigh = false) {
  if (rank === "A") return aceHigh ? 14 : 1;
  return RANKS.indexOf(rank) + 1;
}

function seqValToRank(v) {
  if (v === 1 || v === 14) return "A";
  return RANKS[v - 1];
}

function evaluateMeldWithChoice(cards, preferredSub = null) {
  if (!Array.isArray(cards) || cards.length < 3) return null;
  const norm = cards.filter((c) => c.suit !== "JOKER");
  const jokers = cards.filter((c) => c.suit === "JOKER");
  if (!norm.length) return null;

  const sameRank =
    norm.every((c) => c.rank === norm[0].rank) &&
    new Set(norm.map((c) => c.suit)).size === norm.length &&
    norm.length + jokers.length <= 4;

  if (sameRank) {
    const rank = norm[0].rank;
    const usedSuits = new Set(norm.map((c) => c.suit));
    const missingSuits = SUITS.filter((s) => !usedSuits.has(s));
    const orderedCards = [...norm].sort(
      (a, b) => SUITS.indexOf(a.suit) - SUITS.indexOf(b.suit)
    );
    let points = norm.reduce((sum, c) => sum + baseCardPoints(c, false), 0);
    const singlePts = baseCardPoints(norm[0], false);

    for (let i = 0; i < jokers.length; i++) {
      const subSuit = missingSuits[i] || SUITS[0];
      orderedCards.push({
        ...jokers[i],
        isJokerSubstitute: true,
        effectiveSuit: subSuit,
        effectiveRank: rank,
        effectivePoints: singlePts
      });
      points += singlePts;
    }

    return {
      valid: true,
      type: "set",
      orderedCards,
      points,
      options: []
    };
  }

  if (norm.every((c) => c.suit === norm[0].suit)) {
    const suit = norm[0].suit;
    const candidates = [];

    for (const aceHigh of [false, true]) {
      const vals = norm.map((c) => rankToSeqVal(c.rank, aceHigh));
      if (new Set(vals).size !== vals.length) continue;

      const minV = Math.min(...vals);
      const maxV = Math.max(...vals);

      for (let start = 1; start <= minV; start++) {
        const end = start + cards.length - 1;
        if (end > 14 || minV < start || maxV > end) continue;

        const normByVal = new Map();
        for (const c of norm) {
          normByVal.set(rankToSeqVal(c.rank, aceHigh), c);
        }

        const missingVals = [];
        for (let v = start; v <= end; v++) {
          if (!normByVal.has(v)) missingVals.push(v);
        }
        if (missingVals.length !== jokers.length) continue;

        const isAceLowSeq = !aceHigh && start === 1 && norm.some((c) => c.rank === "A");
        const orderedCards = [];
        const jokerPlacements = [];
        let jokIdx = 0;
        let points = 0;

        for (let v = start; v <= end; v++) {
          if (normByVal.has(v)) {
            const c = normByVal.get(v);
            const pts = baseCardPoints(c, isAceLowSeq);
            orderedCards.push({ ...c, effectivePoints: pts });
            points += pts;
          } else {
            const jCard = jokers[jokIdx++];
            const subRank = seqValToRank(v);
            const isSubAceLow = !aceHigh && v === 1;
            const pts = baseCardPoints({ suit, rank: subRank }, isSubAceLow);
            const placed = {
              ...jCard,
              isJokerSubstitute: true,
              effectiveSuit: suit,
              effectiveRank: subRank,
              effectivePoints: pts
            };
            orderedCards.push(placed);
            jokerPlacements.push({
              jokerId: jCard.id,
              suit,
              rank: subRank,
              label: `${subRank}${suit}`,
              points: pts
            });
            points += pts;
          }
        }

        const primaryPlacement = jokerPlacements[0] || null;
        const optKey = primaryPlacement
          ? `${primaryPlacement.rank}${primaryPlacement.suit}-${start}-${aceHigh ? "H" : "L"}`
          : `run-${start}`;

        candidates.push({
          valid: true,
          type: "run",
          orderedCards,
          points,
          primaryPlacement,
          optKey
        });
      }
    }

    if (!candidates.length) return null;

    const deduped = [];
    const seenKeys = new Set();
    for (const cand of candidates) {
      if (!seenKeys.has(cand.optKey)) {
        seenKeys.add(cand.optKey);
        deduped.push(cand);
      }
    }

    const options = deduped
      .filter((c) => c.primaryPlacement)
      .map((c) => ({
        key: c.optKey,
        rank: c.primaryPlacement.rank,
        suit: c.primaryPlacement.suit,
        label: c.primaryPlacement.label,
        points: c.points
      }));

    let chosen = deduped[0];
    if (preferredSub && preferredSub.rank && preferredSub.suit) {
      const matched = deduped.find(
        (c) =>
          c.primaryPlacement &&
          c.primaryPlacement.rank === preferredSub.rank &&
          c.primaryPlacement.suit === preferredSub.suit
      );
      if (matched) chosen = matched;
    }

    return {
      valid: true,
      type: "run",
      orderedCards: chosen.orderedCards,
      points: chosen.points,
      options
    };
  }

  return null;
}

function evaluateMeld(cards) {
  return evaluateMeldWithChoice(cards, null);
}

function tryReplaceJokerInMeld(meldCards, cardToAdd) {
  if (!cardToAdd || cardToAdd.suit === "JOKER") return null;

  const evCurrent = evaluateMeld(meldCards);
  if (!evCurrent || !evCurrent.valid) return null;

  if (evCurrent.type === "set") {
    const currentSuits = new Set(
      evCurrent.orderedCards.map((c) => (c.isJokerSubstitute ? c.effectiveSuit : c.suit))
    );
    const hasAllFourSuits =
      currentSuits.size === 4 && SUITS.every((s) => currentSuits.has(s));
    if (!hasAllFourSuits) return null;
  }

  const jokerSubIdx = evCurrent.orderedCards.findIndex(
    (c) =>
      c.isJokerSubstitute &&
      c.effectiveSuit === cardToAdd.suit &&
      c.effectiveRank === cardToAdd.rank
  );
  if (jokerSubIdx < 0) return null;

  const replacedSub = evCurrent.orderedCards[jokerSubIdx];
  const reclaimedJoker = {
    id: replacedSub.id,
    suit: "JOKER",
    rank: "JOKER"
  };

  let removedOneJoker = false;
  const nextRawCards = [];
  for (const c of meldCards) {
    if (!removedOneJoker && c.suit === "JOKER" && c.id === reclaimedJoker.id) {
      removedOneJoker = true;
      continue;
    }
    nextRawCards.push({
      id: c.id,
      suit: c.suit,
      rank: c.rank
    });
  }
  if (!removedOneJoker) {
    const anyJokIdx = nextRawCards.findIndex((c) => c.suit === "JOKER");
    if (anyJokIdx >= 0) nextRawCards.splice(anyJokIdx, 1);
  }

  nextRawCards.push({
    id: cardToAdd.id,
    suit: cardToAdd.suit,
    rank: cardToAdd.rank
  });

  const evNext = evaluateMeld(nextRawCards);
  if (!evNext || !evNext.valid) return null;

  return {
    ok: true,
    orderedCards: evNext.orderedCards,
    points: evNext.points,
    reclaimedJoker
  };
}

function isAiPlayer(room, id) {
  return !!(room.aiMeta && room.aiMeta[id]);
}

function clearTimers(room) {
  if (!room) return;
  if (room.turnTimer) {
    clearInterval(room.turnTimer);
    room.turnTimer = null;
  }
  if (room.aiTimeout) {
    clearTimeout(room.aiTimeout);
    room.aiTimeout = null;
  }
}

function getPlayersInfo(room) {
  let humanIdx = 0;
  let aiIdx = 0;
  return room.players.map((id) => {
    const ai = isAiPlayer(room, id);
    const prof = !ai && socketProfiles[id] ? socketProfiles[id] : null;
    const defaultNick = `Igrač ${++humanIdx}`;
    const name = ai
      ? `AI ${++aiIdx}`
      : (prof && prof.nickname ? prof.nickname : defaultNick);
    const avatar = ai
      ? AI_AVATARS[(aiIdx - 1) % AI_AVATARS.length]
      : AVATARS[(humanIdx - 1) % AVATARS.length];
    return {
      id,
      name,
      avatar,
      isAI: ai,
      isHost: id === room.host,
      ready: ai || id === room.host ? true : !!room.ready[id],
      count: (room.hands[id] || []).length,
      opened: !!room.opened[id],
      score: room.scores[id] || 0
    };
  });
}

function sendHand(room, playerId) {
  if (isAiPlayer(room, playerId)) return;
  io.to(playerId).emit("onlineHand", room.hands[playerId] || []);
}

function getPresetRoomsCatalog() {
  return ALLOWED_THRESHOLDS.map((th) => {
    const code = `PRESET${Math.abs(th)}`;
    const room = rooms[code];
    const humanCount = room
      ? room.players.filter((pid) => !isAiPlayer(room, pid)).length
      : 0;
    return {
      code,
      title: `Soba ${th}`,
      loseThreshold: th,
      rewardFirstRc: Math.abs(th),
      playerCount: humanCount,
      maxPlayers: 4,
      gameStarted: !!(room && room.gameStarted)
    };
  });
}

function emitPresetRoomsList(targetSocketOrRoom = null) {
  const payload = getPresetRoomsCatalog();
  if (targetSocketOrRoom) {
    targetSocketOrRoom.emit("presetRoomsList", payload);
  } else {
    io.emit("presetRoomsList", payload);
  }
}

function ensurePresetRooms() {
  for (const th of ALLOWED_THRESHOLDS) {
    const code = `PRESET${Math.abs(th)}`;
    if (!rooms[code]) {
      const room = makeRoomBase(null, th, false);
      room.players = [];
      room.ready = {};
      room.scores = {};
      room.melds = [];
      room.isPresetRoom = true;
      room.title = `Soba ${th}`;
      rooms[code] = room;
    }
  }
  emitPresetRoomsList();
}

function publishRoomLobby(code, room) {
  const playersInfo = getPlayersInfo(room);
  const nonHostPlayers = playersInfo.filter((p) => !p.isHost && !p.isAI);
  const allReady =
    room.players.length >= 2 && nonHostPlayers.every((p) => p.ready);

  io.to(code).emit("roomLobbyState", {
    code,
    title: room.title || `Soba ${code}`,
    isPresetRoom: !!room.isPresetRoom,
    hostId: room.host,
    isAiRoom: !!room.isAiRoom,
    loseThreshold: room.loseThreshold || -100,
    players: playersInfo,
    allReady
  });
}

function publishState(code, room) {
  const len = room.discardPile.length;
  const pInfo = getPlayersInfo(room);
  io.to(code).emit("onlineState", {
    pausedByDisconnect: hasActiveDisconnectGrace(code),
    playerCount: room.players.length,
    isAiRoom: !!room.isAiRoom,
    loseThreshold: room.loseThreshold || -100,
    timeLeft: typeof room.timeLeft === "number" ? room.timeLeft : TURN_SECONDS,
    remainingCards: room.deck.length,
    hasHandCard: !!room.handCard,
    handCard: room.handCard || null,
    handCardTakenBy: room.handCardTakenBy || null,
    handCardPlacedOnDeck: !!room.handCardPlacedOnDeck,
    handNoPickupPlayers: room.handNoPickupPlayers || {},
    handFailedPlayers: room.handFailedPlayers || {},
    discardTakenMustOpenId: room.discardTakenMustOpenId || null,
    discardTop: len ? room.discardPile[len - 1] : null,
    discardPrev: len > 1 ? room.discardPile[len - 2] : null,
    discardCount: len,
    currentPlayerId: room.players[room.currentTurnIndex],
    playerIds: room.players,
    hasDrawn: room.hasDrawn,
    melds: room.melds,
    opened: room.opened,
    scores: room.scores,
    roundHistory: room.roundHistory || [],
    lastRoundSummary: room.lastRoundSummary || null,
    roundNumber: room.roundNumber || 1,
    awaitingMatchDecision: !!room.awaitingMatchDecision,
    playersInfo: pInfo,
    playerCounts: pInfo.map((p) => ({
      id: p.id,
      name: p.name,
      avatar: p.avatar,
      isAI: p.isAI,
      count: p.count,
      opened: p.opened,
      score: p.score
    }))
  });
}

function drawFromStock(room) {
  if (room.deck.length === 0 && room.discardPile.length > 1) {
    const top = room.discardPile.pop();
    room.deck = room.discardPile.splice(0);

    for (let i = room.deck.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [room.deck[i], room.deck[j]] = [room.deck[j], room.deck[i]];
    }

    room.discardPile = [top];
  }
  return room.deck.pop() || null;
}

function findAiMeld(hand) {
  for (const r of RANKS) {
    const g = hand.filter((c) => c.suit !== "JOKER" && c.rank === r);
    if (g.length >= 3) return g.slice(0, 3);
  }
  for (const s of SUITS) {
    const same = hand
      .filter((c) => c.suit !== "JOKER" && c.suit === s)
      .sort((a, b) => rankToSeqVal(a.rank) - rankToSeqVal(b.rank));
    for (let i = 0; i < same.length - 2; i++) {
      if (
        rankToSeqVal(same[i + 1].rank) === rankToSeqVal(same[i].rank) + 1 &&
        rankToSeqVal(same[i + 2].rank) === rankToSeqVal(same[i].rank) + 2
      ) {
        return same.slice(i, i + 3);
      }
    }
  }
  return null;
}

function executeAiStep(code, room, botId) {
  if (!rooms[code] || !room.gameStarted || room.awaitingMatchDecision || hasActiveDisconnectGrace(code)) return;
  if (room.players[room.currentTurnIndex] !== botId) return;

  room.hands[botId] = room.hands[botId] || [];
  if (!room.hasDrawn) {
    const drawn = drawFromStock(room) || room.discardPile.pop() || null;
    if (drawn) room.hands[botId].push(drawn);
    room.hasDrawn = true;
  }

  const candidate = findAiMeld(room.hands[botId]);
  if (candidate) {
    const ev = evaluateMeld(candidate);
    if (ev && ev.valid && (room.opened[botId] || ev.points >= 51)) {
      const used = new Set(candidate.map((c) => c.id));
      room.hands[botId] = room.hands[botId].filter((c) => !used.has(c.id));
      room.opened[botId] = true;
      const pInfo = getPlayersInfo(room);
      const botObj = pInfo.find((p) => p.id === botId);
      room.melds.push({
        id: `m-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        ownerId: botId,
        ownerName: botObj ? botObj.name : "AI",
        cards: ev.orderedCards,
        points: ev.points
      });
    }
  }

  if (room.hands[botId].length === 0) {
    return settleRound(
      code,
      room,
      botId,
      isHandOutForPlayer(room, botId, false) ? "hand_out" : "normal_out"
    );
  }

  const thrown = room.hands[botId].pop();
  if (thrown) room.discardPile.push(thrown);
  room.hasDrawn = false;

  if (room.hands[botId].length === 0) {
    return settleRound(
      code,
      room,
      botId,
      isHandOutForPlayer(room, botId, false) ? "hand_out" : "normal_out"
    );
  }

  room.currentTurnIndex = (room.currentTurnIndex + 1) % room.players.length;
  startTurnTimer(code, room);
}

function scheduleAiIfTurn(code, room) {
  if (room.aiTimeout) {
    clearTimeout(room.aiTimeout);
    room.aiTimeout = null;
  }
  const activeId = room.players[room.currentTurnIndex];
  if (!activeId || !isAiPlayer(room, activeId) || !room.gameStarted || room.awaitingMatchDecision || hasActiveDisconnectGrace(code)) {
    return;
  }
  room.aiTimeout = setTimeout(() => {
    executeAiStep(code, room, activeId);
  }, 850);
}

function startTurnTimer(code, room) {
  clearTimers(room);
  if (!room.gameStarted || room.awaitingMatchDecision || hasActiveDisconnectGrace(code)) return;

  room.timeLeft = TURN_SECONDS;
  publishState(code, room);
  scheduleAiIfTurn(code, room);

  room.turnTimer = setInterval(() => {
    if (!rooms[code] || !room.gameStarted || room.awaitingMatchDecision || hasActiveDisconnectGrace(code)) {
      clearTimers(room);
      return;
    }

    room.timeLeft -= 1;
    if (room.timeLeft > 0) {
      io.to(code).emit("onlineTimerTick", {
        timeLeft: room.timeLeft,
        currentPlayerId: room.players[room.currentTurnIndex]
      });
      return;
    }

    clearTimers(room);
    const activeId = room.players[room.currentTurnIndex];
    if (!activeId || hasActiveDisconnectGrace(code)) {
      clearTimers(room);
      return;
    }

    if (!room.hasDrawn) {
      const drawnCard = drawFromStock(room) || room.discardPile.pop() || null;
      if (drawnCard) {
        room.hands[activeId] = room.hands[activeId] || [];
        room.hands[activeId].push(drawnCard);
      }
      room.hasDrawn = true;
    }

    const hand = room.hands[activeId] || [];
    if (hand.length > 0) {
      let discardIdx = hand.length - 1;
      if (room.discardTakenMustOpenId === activeId) {
        discardIdx = hand.length - 1;
        room.discardTakenMustOpenId = null;
      }
      if (room.handCardTakenBy === activeId) {
        room.handFailedPlayers[activeId] = true;
        room.handCardTakenBy = null;
        room.handCardPlacedOnDeck = false;
      }
      const [thrown] = hand.splice(discardIdx, 1);
      room.discardPile.push(thrown);
    }

    room.hasDrawn = false;

    if ((room.hands[activeId] || []).length === 0) {
      return settleRound(
        code,
        room,
        activeId,
        isHandOutForPlayer(room, activeId, false) ? "hand_out" : "normal_out"
      );
    }

    room.currentTurnIndex = (room.currentTurnIndex + 1) % room.players.length;
    sendHand(room, activeId);
    io.to(code).emit("onlineGameError", "Isteklo je 30 sekundi — potez je automatski završen.");
    startTurnTimer(code, room);
  }, 1000);
}

function initRound(room, startIndex = 0) {
  room.deck = createDeck();
  room.handCard = room.deck.pop() || null;
  room.handCardTakenBy = null;
  room.handCardPlacedOnDeck = false;
  room.handNoPickupPlayers = {};
  room.handFailedPlayers = {};
  room.discardTakenMustOpenId = null;
  room.discardPile = [];
  room.hands = {};
  room.melds = [];
  room.opened = {};
  room.awaitingMatchDecision = false;
  room.matchDecisionVotes = {};
  room.currentTurnIndex = startIndex % room.players.length;
  room.hasDrawn = true;
  room.timeLeft = TURN_SECONDS;

  room.players.forEach((playerId, idx) => {
    const isStarter = idx === room.currentTurnIndex;
    room.hands[playerId] = room.deck.splice(0, isStarter ? 15 : 14);
    room.opened[playerId] = false;
  });
}

function isHandOutForPlayer(room, playerId, asHandNoPickup = false) {
  return !!(
    asHandNoPickup ||
    (room.handNoPickupPlayers && room.handNoPickupPlayers[playerId]) ||
    (room.handCardTakenBy === playerId && room.handCardPlacedOnDeck)
  );
}

function settleRound(code, room, winnerId, modeType) {
  clearTimers(room);
  clearRoomDisconnectGraces(code);
  const roundDeltas = {};
  const roundNotes = {};
  const pInfo = getPlayersInfo(room);
  const nameMap = Object.fromEntries(pInfo.map((p) => [p.id, `${p.avatar} ${p.name}`]));
  const isHandWin = modeType === "hand_out";
  const threshold = normalizeThreshold(room.loseThreshold);

  for (const pid of room.players) {
    const remCards = room.hands[pid] || [];
    const remPts = handRemainingPoints(remCards);
    const isOpened = !!room.opened[pid];
    const failedHand = !!(room.handFailedPlayers && room.handFailedPlayers[pid]);

    if (pid === winnerId) {
      if (isHandWin) {
        roundDeltas[pid] = -120;
        roundNotes[pid] = "HAND izlaz (-120)";
      } else {
        roundDeltas[pid] = -40;
        roundNotes[pid] = "Klasični izlaz (-40)";
      }
    } else if (failedHand) {
      roundDeltas[pid] = 120;
      roundNotes[pid] = "Fulan HAND (+120)";
    } else if (!isOpened) {
      const closedPenalty = isHandWin ? 200 : 100;
      roundDeltas[pid] = closedPenalty;
      roundNotes[pid] = `Zatvoren (+${closedPenalty})`;
    } else {
      roundDeltas[pid] = isHandWin ? remPts * 2 : remPts;
      roundNotes[pid] = isHandWin
        ? `Karte x2 HAND (+${roundDeltas[pid]})`
        : `Karte u ruci (+${roundDeltas[pid]})`;
    }

    room.scores[pid] = (room.scores[pid] || 0) + roundDeltas[pid];
  }

  const summary = {
    roundNumber: room.roundNumber || 1,
    winnerId,
    winnerLabel: nameMap[winnerId] || winnerId,
    modeType,
    loseThreshold: threshold,
    items: room.players.map((pid) => ({
      id: pid,
      label: nameMap[pid] || pid,
      delta: roundDeltas[pid],
      total: room.scores[pid],
      note: roundNotes[pid]
    }))
  };

  room.lastRoundSummary = summary;
  room.roundHistory.push({
    roundNumber: room.roundNumber || 1,
    deltas: { ...roundDeltas },
    totals: { ...room.scores }
  });

  for (const pid of room.players) {
    sendHand(room, pid);
  }
  publishState(code, room);

  const updatedInfo = getPlayersInfo(room);
  const reachedThreshold = updatedInfo.some((p) => p.score <= threshold);

  if (reachedThreshold) {
    const sorted = [...updatedInfo].sort((a, b) => a.score - b.score);
    const matchWinner = sorted[0];
    const matchLosers = updatedInfo.filter((p) => p.id !== matchWinner.id);

    const rcRewards = {};
    const standings = sorted.map((p, idx) => {
      const rewardRc = isAiPlayer(room, p.id) ? 0 : getPlacementReward(threshold, idx);
      if (!isAiPlayer(room, p.id)) {
        addBalance(p.id, rewardRc);
        recordMatchStats(p.id, {
          won: p.id === matchWinner.id,
          finalScore: p.score
        });
        emitWallet(p.id);
      }
      rcRewards[p.id] = rewardRc;
      return {
        place: idx + 1,
        id: p.id,
        name: p.name,
        avatar: p.avatar,
        isAI: p.isAI,
        score: p.score,
        rewardRc
      };
    });

    room.awaitingMatchDecision = true;
    room.matchDecisionVotes = {};

    io.to(code).emit("onlineMatchEnded", {
      roundNumber: room.roundNumber,
      modeType,
      loseThreshold: threshold,
      roundDeltas,
      roundSummary: summary,
      scores: room.scores,
      roundHistory: room.roundHistory,
      winnerId: matchWinner.id,
      winnerName: matchWinner.name,
      loserIds: matchLosers.map((l) => l.id),
      rcRewards,
      standings,
      players: updatedInfo
    });
    publishState(code, room);
    return;
  }

  io.to(code).emit("onlineRoundEnded", {
    roundNumber: room.roundNumber,
    modeType,
    loseThreshold: threshold,
    roundDeltas,
    roundSummary: summary,
    scores: room.scores,
    roundHistory: room.roundHistory,
    players: updatedInfo
  });

  room.roundNumber = (room.roundNumber || 1) + 1;
  const nextStarter = (room.currentTurnIndex + 1) % room.players.length;
  initRound(room, nextStarter);

  for (const pid of room.players) {
    sendHand(room, pid);
  }
  startTurnTimer(code, room);
}

function makeRoomBase(hostId, loseThreshold, isAiRoom = false) {
  return {
    players: hostId ? [hostId] : [],
    host: hostId || null,
    isAiRoom: !!isAiRoom,
    isPresetRoom: false,
    title: null,
    aiMeta: {},
    playerAccounts: {},
    loseThreshold: normalizeThreshold(loseThreshold),
    ready: hostId ? { [hostId]: true } : {},
    scores: hostId ? { [hostId]: 0 } : {},
    roundHistory: [],
    lastRoundSummary: null,
    roundNumber: 1,
    gameStarted: false,
    awaitingMatchDecision: false,
    matchDecisionVotes: {},
    deck: [],
    handCard: null,
    handCardTakenBy: null,
    handCardPlacedOnDeck: false,
    handNoPickupPlayers: {},
    handFailedPlayers: {},
    discardTakenMustOpenId: null,
    discardPile: [],
    hands: {},
    melds: [],
    opened: {},
    currentTurnIndex: 0,
    hasDrawn: false,
    timeLeft: TURN_SECONDS,
    turnTimer: null,
    aiTimeout: null
  };
}

io.on("connection", (socket) => {
  console.log("Igrač se spojio:", socket.id);
  getProfile(socket.id);
  emitWallet(socket.id);
  emitPresetRoomsList(socket);

  socket.on("resumeSession", (payload = {}) => {
    const token = payload.sessionToken;
    const username = findUserByToken(token);
    let activePlayerId = null;

    if (username && persistentStore.credentials[username]) {
      const cred = persistentStore.credentials[username];
      const pid = cred.playerId;
      const acc = getOrCreateAccount(pid, cred.nickname || username);
      socketProfiles[socket.id] = {
        playerId: pid,
        username,
        nickname: acc.nickname,
        isAuthenticated: true
      };
      activePlayerId = pid;
    } else {
      const pid = sanitizePlayerId(payload.playerId) || `guest-${socket.id.slice(0, 8)}`;
      const nick = sanitizeNickname(payload.nickname, "Gost");
      const acc = getOrCreateAccount(pid, nick);
      socketProfiles[socket.id] = {
        playerId: pid,
        username: null,
        nickname: acc.nickname,
        isAuthenticated: false
      };
      activePlayerId = pid;
    }

    emitWallet(socket.id);
    const reconnected = tryReconnectPlayerToRoom(socket, activePlayerId);
    if (!reconnected) {
      refreshRoomForSocket(socket);
    }
  });
  socket.on("requestReconnectToGame", (payload = {}) => {
    const prof = getProfile(socket.id);
    const pid = sanitizePlayerId(payload.playerId) || prof.playerId;
    if (!tryReconnectPlayerToRoom(socket, pid)) {
      socket.emit("onlineGameError", "Nema aktivne partije za povratak.");
    }
  });

  socket.on("authRegister", (payload = {}) => {
    const username = sanitizeUsername(payload.username);
    const password = String(payload.password || "");
    const nickname = sanitizeNickname(payload.nickname, username || "Igrač");

    if (!username) {
      return socket.emit("authError", "Korisničko ime mora imati najmanje 3 znaka (slova, brojevi, ._ -).");
    }
    if (password.length < 4) {
      return socket.emit("authError", "Lozinka mora imati najmanje 4 znaka.");
    }
    if (persistentStore.credentials[username]) {
      return socket.emit("authError", "To korisničko ime već postoji. Prijavi se ili odaberi drugo.");
    }

    const currentProf = getProfile(socket.id);
    const currentAcc = getOrCreateAccount(currentProf.playerId, currentProf.nickname);
    const pid = `user-${username}-${crypto.randomBytes(3).toString("hex")}`;

    persistentStore.accounts[pid] = {
      rc: typeof currentAcc.rc === "number" ? currentAcc.rc : STARTING_RC,
      nickname,
      wins: currentAcc.wins || 0,
      gamesPlayed: currentAcc.gamesPlayed || 0,
      bestScore: currentAcc.bestScore ?? null
    };

    persistentStore.credentials[username] = {
      playerId: pid,
      nickname,
      passwordHash: hashPassword(password),
      tokens: []
    };

    const token = issueSessionToken(username);
    scheduleSavePersistentData();

    socketProfiles[socket.id] = {
      playerId: pid,
      username,
      nickname,
      isAuthenticated: true
    };

    socket.emit("authSuccess", {
      sessionToken: token,
      playerId: pid,
      username,
      nickname,
      message: `Račun "${username}" je izrađen i prijavljen!`
    });
    emitWallet(socket.id);
    refreshRoomForSocket(socket);
  });

  socket.on("authLogin", (payload = {}) => {
    const username = sanitizeUsername(payload.username);
    const password = String(payload.password || "");

    if (!username || !password) {
      return socket.emit("authError", "Upiši korisničko ime i lozinku.");
    }

    const cred = persistentStore.credentials[username];
    if (!cred || !verifyPassword(password, cred.passwordHash)) {
      return socket.emit("authError", "Pogrešno korisničko ime ili lozinka.");
    }

    const pid = cred.playerId;
    const acc = getOrCreateAccount(pid, cred.nickname || username);
    const token = issueSessionToken(username);

    socketProfiles[socket.id] = {
      playerId: pid,
      username,
      nickname: acc.nickname,
      isAuthenticated: true
    };

    socket.emit("authSuccess", {
      sessionToken: token,
      playerId: pid,
      username,
      nickname: acc.nickname,
      message: `Dobrodošao/la natrag, ${acc.nickname}!`
    });
    emitWallet(socket.id);
    refreshRoomForSocket(socket);
  });

  socket.on("authLogout", (payload = {}) => {
    const prof = getProfile(socket.id);
    if (prof.username && persistentStore.credentials[prof.username] && payload.sessionToken) {
      const cred = persistentStore.credentials[prof.username];
      cred.tokens = (cred.tokens || []).filter((t) => t !== payload.sessionToken);
      scheduleSavePersistentData();
    }

    const guestId = sanitizePlayerId(payload.guestPlayerId) || `guest-${socket.id.slice(0, 8)}`;
    const guestNick = sanitizeNickname(payload.guestNickname, "Gost");
    const acc = getOrCreateAccount(guestId, guestNick);

    socketProfiles[socket.id] = {
      playerId: guestId,
      username: null,
      nickname: acc.nickname,
      isAuthenticated: false
    };

    socket.emit("authLoggedOut", { guestPlayerId: guestId, nickname: acc.nickname });
    emitWallet(socket.id);
    refreshRoomForSocket(socket);
  });

  socket.on("registerProfile", (payload = {}) => {
    const prof = getProfile(socket.id);
    const nick = sanitizeNickname(payload.nickname, prof.nickname || "Igrač");

    if (prof.isAuthenticated && prof.username && persistentStore.credentials[prof.username]) {
      const acc = getOrCreateAccount(prof.playerId, nick);
      acc.nickname = nick;
      persistentStore.credentials[prof.username].nickname = nick;
      prof.nickname = nick;
      scheduleSavePersistentData();
      emitWallet(socket.id);
      refreshRoomForSocket(socket);
      return;
    }

    const pid = sanitizePlayerId(payload.playerId) || `guest-${socket.id.slice(0, 8)}`;
    const acc = getOrCreateAccount(pid, nick);
    acc.nickname = nick;
    scheduleSavePersistentData();
    socketProfiles[socket.id] = {
      playerId: pid,
      username: null,
      nickname: acc.nickname,
      isAuthenticated: false
    };
    emitWallet(socket.id);
    refreshRoomForSocket(socket);
  });

  socket.on("syncAiMatchResult", (payload = {}) => {
    const earnedRc = Math.max(0, Math.min(2000, Number(payload.earnedRc) || 0));
    const won = !!payload.won;
    const finalScore = typeof payload.finalScore === "number" ? payload.finalScore : null;
    if (earnedRc > 0) {
      addBalance(socket.id, earnedRc);
    }
    recordMatchStats(socket.id, { won, finalScore });
    emitWallet(socket.id);
  });

  socket.on("requestLobbyData", () => {
    emitWallet(socket.id);
    emitPresetRoomsList(socket);
  });

  socket.on("startAiMatch", (opts = {}) => {
    const prevCode = socket.data.roomCode;
    if (prevCode && rooms[prevCode] && rooms[prevCode].isAiRoom) {
      clearTimers(rooms[prevCode]);
      socket.leave(prevCode);
      delete rooms[prevCode];
    }

    let code;
    do {
      code = "AI" + Math.random().toString(36).substring(2, 5).toUpperCase();
    } while (rooms[code]);

    const aiCount = Math.min(3, Math.max(1, Number(opts && opts.aiCount) || 1));
    const loseThreshold = normalizeThreshold(opts && opts.loseThreshold);
    const room = makeRoomBase(socket.id, loseThreshold, true);

    for (let i = 1; i <= aiCount; i++) {
      const botId = `bot-${code}-${i}`;
      room.players.push(botId);
      room.aiMeta[botId] = true;
      room.scores[botId] = 0;
    }

    room.melds = [];
    room.gameStarted = true;
    room.roundNumber = 1;
    room.roundHistory = [];
    room.lastRoundSummary = null;

    rooms[code] = room;
    socket.data.roomCode = code;
    socket.join(code);

    initRound(room, 0);
    sendHand(room, socket.id);

    io.to(code).emit("onlineGameStarted", {
      playerCount: room.players.length,
      isAiRoom: true,
      aiCount,
      loseThreshold: room.loseThreshold
    });

    startTurnTimer(code, room);
  });

  socket.on("createRoom", (opts = {}) => {
    const currentRc = getBalance(socket.id);
    if (currentRc < ROOM_CREATE_COST_RC) {
      return socket.emit(
        "roomError",
        `Potrebno je ${ROOM_CREATE_COST_RC} RC za izradu sobe (imaš ${currentRc} RC).`
      );
    }

    addBalance(socket.id, -ROOM_CREATE_COST_RC);
    emitWallet(socket.id);

    let code;
    do {
      code = Math.random().toString(36).substring(2, 6).toUpperCase();
    } while (rooms[code]);

    const loseThreshold = normalizeThreshold(opts && opts.loseThreshold);
    const room = makeRoomBase(socket.id, loseThreshold, false);
    const prof = getProfile(socket.id);
    room.playerAccounts[prof.playerId] = socket.id;
    room.title = `Vlastita soba ${loseThreshold}`;
    room.melds = [];

    rooms[code] = room;
    socket.data.roomCode = code;
    socket.join(code);
    socket.emit("roomCreated", code);
    publishRoomLobby(code, rooms[code]);
  });

  socket.on("joinPresetRoom", (thresholdVal) => {
    const th = normalizeThreshold(thresholdVal);
    const code = `PRESET${Math.abs(th)}`;
    ensurePresetRooms();
    const room = rooms[code];
    if (!room) return socket.emit("roomError", "Soba nije dostupna.");
    if (room.gameStarted) return socket.emit("roomError", "Partija u ovoj sobi je već počela.");
    if (room.players.length >= 4) return socket.emit("roomError", "Soba je puna.");
    if (room.players.includes(socket.id)) return;

    if (!room.host) {
      room.host = socket.id;
      room.ready[socket.id] = true;
    } else {
      room.ready[socket.id] = false;
    }

    const prof = getProfile(socket.id);
    room.playerAccounts[prof.playerId] = socket.id;
    room.players.push(socket.id);
    room.scores[socket.id] = 0;
    socket.data.roomCode = code;
    socket.join(code);
    socket.emit("roomJoined", code);
    publishRoomLobby(code, room);
    emitPresetRoomsList();
  });

  socket.on("joinRoom", (rawCode) => {
    const code = String(rawCode).toUpperCase().trim();
    const room = rooms[code];

    if (!room) return socket.emit("roomError", "Soba ne postoji.");
    if (room.isAiRoom) return socket.emit("roomError", "Ovo je AI partija.");
    if (room.gameStarted) return socket.emit("roomError", "Igra je već započela.");
    if (room.players.length >= 4) return socket.emit("roomError", "Soba je puna.");
    if (room.players.includes(socket.id)) return;

    if (!room.host) {
      room.host = socket.id;
      room.ready[socket.id] = true;
    } else {
      room.ready[socket.id] = false;
    }

    const prof = getProfile(socket.id);
    room.playerAccounts[prof.playerId] = socket.id;
    room.players.push(socket.id);
    room.scores[socket.id] = 0;
    socket.data.roomCode = code;
    socket.join(code);
    socket.emit("roomJoined", code);
    publishRoomLobby(code, room);
    emitPresetRoomsList();
  });

  socket.on("toggleReady", () => {
    const code = socket.data.roomCode;
    const room = rooms[code];
    if (!room || room.gameStarted) return;
    if (socket.id === room.host) return;

    room.ready[socket.id] = !room.ready[socket.id];
    publishRoomLobby(code, room);
  });

  socket.on("startOnlineGame", () => {
    const code = socket.data.roomCode;
    const room = rooms[code];

    if (!room) return socket.emit("onlineGameError", "Nisi u sobi.");
    if (socket.id !== room.host)
      return socket.emit("onlineGameError", "Samo domaćin može pokrenuti igru.");
    if (room.players.length < 2)
      return socket.emit("onlineGameError", "Potrebna su najmanje 2 igrača.");

    const othersNotReady = room.players.some(
      (pid) => !isAiPlayer(room, pid) && pid !== room.host && !room.ready[pid]
    );
    if (othersNotReady) {
      return socket.emit("onlineGameError", "Svi igrači moraju biti spremni (READY).");
    }

    if (room.gameStarted) return;

    const wasPreset = !!room.isPresetRoom;
    const presetThreshold = room.loseThreshold;
    if (wasPreset) {
      room.isPresetRoom = false;
      ensurePresetRooms();
    }

    room.playerAccounts = room.playerAccounts || {};
    for (const pid of room.players) {
      if (!isAiPlayer(room, pid)) {
        const prof = getProfile(pid);
        room.playerAccounts[prof.playerId] = pid;
      }
    }

    room.gameStarted = true;
    room.roundNumber = 1;
    room.roundHistory = [];
    room.lastRoundSummary = null;
    for (const pid of room.players) {
      room.scores[pid] = 0;
    }

    initRound(room, 0);

    for (const playerId of room.players) {
      sendHand(room, playerId);
    }

    io.to(code).emit("onlineGameStarted", {
      playerCount: room.players.length,
      isAiRoom: !!room.isAiRoom,
      loseThreshold: presetThreshold
    });

    startTurnTimer(code, room);
  });

  socket.on("chooseAfterMinus100", (choice) => {
    const code = socket.data.roomCode;
    const room = rooms[code];
    if (!room || !room.awaitingMatchDecision) return;

    if (choice === "exit_menu") {
      clearTimers(room);
      clearRoomDisconnectGraces(code);
      if (room.isAiRoom) {
        delete rooms[code];
        socket.data.roomCode = null;
        socket.emit("onlineReturnedToMenu");
        return;
      }
      room.gameStarted = false;
      room.awaitingMatchDecision = false;
      room.matchDecisionVotes = {};
      for (const pid of room.players) {
        if (!isAiPlayer(room, pid) && pid !== room.host) room.ready[pid] = false;
      }
      io.to(code).emit("onlineReturnedToMenu");
      publishRoomLobby(code, room);
      return;
    }

    if (choice === "new_cycle") {
      if (room.isAiRoom) {
        room.roundNumber = 1;
        room.roundHistory = [];
        room.lastRoundSummary = null;
        for (const pid of room.players) {
          room.scores[pid] = 0;
        }
        initRound(room, 0);
        sendHand(room, socket.id);
        startTurnTimer(code, room);
        return;
      }

      room.matchDecisionVotes[socket.id] = "new_cycle";
      const humanPlayers = room.players.filter((pid) => !isAiPlayer(room, pid));
      const allChoseNew = humanPlayers.every(
        (pid) => room.matchDecisionVotes[pid] === "new_cycle"
      );
      if (allChoseNew) {
        room.roundNumber = 1;
        room.roundHistory = [];
        room.lastRoundSummary = null;
        for (const pid of room.players) {
          room.scores[pid] = 0;
        }
        initRound(room, 0);
        for (const pid of room.players) {
          sendHand(room, pid);
        }
        startTurnTimer(code, room);
      } else {
        io.to(code).emit("onlineGameError", "Čeka se da svi igrači odaberu novi krug...");
      }
    }
  });

  socket.on("leaveGameRoom", () => {
    const code = socket.data.roomCode;
    const room = rooms[code];
    if (!room) return;
    clearTimers(room);
    clearRoomDisconnectGraces(code);
    if (room.isAiRoom) {
      delete rooms[code];
      socket.leave(code);
      socket.data.roomCode = null;
      return;
    }
    socket.leave(code);
    socket.data.roomCode = null;
    room.players = room.players.filter((id) => id !== socket.id);
    if (room.isPresetRoom) {
      room.host = room.players[0] || null;
      if (room.host) room.ready[room.host] = true;
      publishRoomLobby(code, room);
      emitPresetRoomsList();
      return;
    }
    if (!room.players.some((id) => !isAiPlayer(room, id))) {
      delete rooms[code];
    } else if (room.host === socket.id) {
      room.host = room.players.find((id) => !isAiPlayer(room, id)) || room.players[0];
      room.ready[room.host] = true;
      publishRoomLobby(code, room);
    }
  });

  socket.on("drawOnlineCard", (source) => {
    const code = socket.data.roomCode;
    const room = rooms[code];

    if (!room || !room.gameStarted || room.awaitingMatchDecision || hasActiveDisconnectGrace(code)) return;
    if (room.players[room.currentTurnIndex] !== socket.id) {
      return socket.emit("onlineGameError", "Nije tvoj potez.");
    }
    if (room.hasDrawn) {
      return socket.emit("onlineGameError", "Već si izvukao/la kartu.");
    }

    if (source === "hand") {
      if (!room.handCard) {
        return socket.emit("onlineGameError", "Hand karta više nije dostupna.");
      }
      const hCard = room.handCard;
      room.handCard = null;
      room.handCardTakenBy = socket.id;
      room.handCardPlacedOnDeck = false;
      room.hands[socket.id].push(hCard);
      room.hasDrawn = true;
      sendHand(room, socket.id);
      publishState(code, room);
      return;
    }

    let card = null;
    if (source === "discard") {
      card = room.discardPile.pop() || null;
      if (!card) {
        return socket.emit("onlineGameError", "Na odbačenoj hrpi nema karata.");
      }
      room.discardTakenMustOpenId = socket.id;
    } else if (source === "stock") {
      card = drawFromStock(room);
      if (!card) {
        return socket.emit("onlineGameError", "U špilu nema karata.");
      }
    } else {
      return;
    }

    room.hands[socket.id].push(card);
    room.hasDrawn = true;

    sendHand(room, socket.id);
    publishState(code, room);
  });

  socket.on("placeOnHandDeck", (cardId) => {
    const code = socket.data.roomCode;
    const room = rooms[code];

    if (!room || !room.gameStarted || room.awaitingMatchDecision || hasActiveDisconnectGrace(code)) return;
    if (room.players[room.currentTurnIndex] !== socket.id) {
      return socket.emit("onlineGameError", "Nije tvoj potez.");
    }
    if (!room.hasDrawn) {
      return socket.emit("onlineGameError", "Prvo izvuci kartu.");
    }
    if (room.handCard) {
      return socket.emit("onlineGameError", "Na HAND mjestu već postoji karta.");
    }

    const hand = room.hands[socket.id] || [];
    const idx = hand.findIndex((c) => c.id === cardId);
    if (idx < 0) {
      return socket.emit("onlineGameError", "Karta nije u tvojoj ruci.");
    }

    const [card] = hand.splice(idx, 1);
    room.handCard = card;
    if (room.handCardTakenBy === socket.id) {
      room.handCardPlacedOnDeck = true;
    }

    if (hand.length === 0) {
      return settleRound(
        code,
        room,
        socket.id,
        isHandOutForPlayer(room, socket.id, false) ? "hand_out" : "normal_out"
      );
    }

    sendHand(room, socket.id);
    publishState(code, room);
  });

  socket.on("layOnlineMelds", (payload) => {
    const code = socket.data.roomCode;
    const room = rooms[code];

    if (!room || !room.gameStarted || room.awaitingMatchDecision || hasActiveDisconnectGrace(code)) return;
    if (room.players[room.currentTurnIndex] !== socket.id) {
      return socket.emit("onlineGameError", "Nije tvoj potez.");
    }
    if (!room.hasDrawn) {
      return socket.emit("onlineGameError", "Prvo izvuci kartu.");
    }

    const meldGroupsIds = Array.isArray(payload) ? payload : payload && payload.groups;
    const asHandNoPickup = !Array.isArray(payload) && !!(payload && payload.asHandNoPickup);

    if (!Array.isArray(meldGroupsIds) || meldGroupsIds.length === 0) {
      return socket.emit("onlineGameError", "Odaberi barem jednu kombinaciju (min. 3 karte).");
    }

    const hand = room.hands[socket.id] || [];
    const allUsedIds = new Set();
    const validatedGroups = [];
    let totalPoints = 0;

    for (let gIdx = 0; gIdx < meldGroupsIds.length; gIdx++) {
      const groupIds = meldGroupsIds[gIdx];
      if (!Array.isArray(groupIds) || groupIds.length < 3) {
        return socket.emit(
          "onlineGameError",
          `Kombinacija #${gIdx + 1} mora imati barem 3 karte.`
        );
      }

      const groupCards = [];
      for (const id of groupIds) {
        if (allUsedIds.has(id)) {
          return socket.emit("onlineGameError", "Ista karta ne može biti u dvije kombinacije.");
        }
        const card = hand.find((c) => c.id === id);
        if (!card) {
          return socket.emit("onlineGameError", "Neke odabrane karte nisu u tvojoj ruci.");
        }
        allUsedIds.add(id);
        groupCards.push(card);
      }

      const evalRes = evaluateMeld(groupCards);
      if (!evalRes || !evalRes.valid) {
        if (room.handCardTakenBy === socket.id || asHandNoPickup) {
          room.handFailedPlayers[socket.id] = true;
          room.handCardTakenBy = null;
          room.handCardPlacedOnDeck = false;
          sendHand(room, socket.id);
          publishState(code, room);
          return socket.emit(
            "onlineGameError",
            "HAND fulan — karte ostaju u ruci, penal bodovi se obračunavaju na kraju runde."
          );
        }
        return socket.emit(
          "onlineGameError",
          `Kombinacija #${gIdx + 1} nije valjana terca ili niz.`
        );
      }

      totalPoints += evalRes.points;
      validatedGroups.push({
        cards: evalRes.orderedCards,
        points: evalRes.points
      });
    }

    if (!room.opened[socket.id] && totalPoints < 51) {
      if (room.handCardTakenBy === socket.id || asHandNoPickup) {
        room.handFailedPlayers[socket.id] = true;
        room.handCardTakenBy = null;
        room.handCardPlacedOnDeck = false;
        sendHand(room, socket.id);
        publishState(code, room);
        return socket.emit(
          "onlineGameError",
          `HAND fulan (manje od 51 bod: ${totalPoints}) — karte ostaju u ruci, penal ide na kraju runde.`
        );
      }
      return socket.emit(
        "onlineGameError",
        `Za otvaranje trebaš ukupno barem 51 bod (odabrano: ${totalPoints}).`
      );
    }

    room.hands[socket.id] = hand.filter((c) => !allUsedIds.has(c.id));
    room.opened[socket.id] = true;
    if (asHandNoPickup) {
      room.handNoPickupPlayers[socket.id] = true;
    }
    if (room.discardTakenMustOpenId === socket.id) {
      room.discardTakenMustOpenId = null;
    }

    const pInfo = getPlayersInfo(room);
    const meObj = pInfo.find((p) => p.id === socket.id);
    for (const grp of validatedGroups) {
      room.melds.push({
        id: `m-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        ownerId: socket.id,
        ownerName: meObj ? meObj.name : "Igrač",
        cards: grp.cards,
        points: grp.points
      });
    }

    if (room.hands[socket.id].length === 0) {
      return settleRound(
        code,
        room,
        socket.id,
        isHandOutForPlayer(room, socket.id, asHandNoPickup) ? "hand_out" : "normal_out"
      );
    }

    sendHand(room, socket.id);
    publishState(code, room);
  });

  socket.on("addCardToMeld", ({ meldId, cardId, jokerChoice }) => {
    const code = socket.data.roomCode;
    const room = rooms[code];

    if (!room || !room.gameStarted || room.awaitingMatchDecision || hasActiveDisconnectGrace(code)) return;
    if (room.players[room.currentTurnIndex] !== socket.id) {
      return socket.emit("onlineGameError", "Nije tvoj potez.");
    }
    if (!room.hasDrawn) {
      return socket.emit("onlineGameError", "Prvo izvuci kartu.");
    }
    if (!room.opened[socket.id]) {
      return socket.emit("onlineGameError", "Prvo se moraš otvoriti (51+ bodova).");
    }

    const meld = room.melds.find((m) => m.id === meldId);
    if (!meld) {
      return socket.emit("onlineGameError", "Kombinacija na stolu nije pronađena.");
    }

    const hand = room.hands[socket.id] || [];
    const cardIdx = hand.findIndex((c) => c.id === cardId);
    if (cardIdx < 0) {
      return socket.emit("onlineGameError", "Odabrana karta nije u tvojoj ruci.");
    }

    const cardToAdd = hand[cardIdx];

    const jokerReplace = tryReplaceJokerInMeld(meld.cards, cardToAdd);
    if (jokerReplace && jokerReplace.ok) {
      hand.splice(cardIdx, 1);
      hand.push(jokerReplace.reclaimedJoker);
      meld.cards = jokerReplace.orderedCards;
      meld.points = jokerReplace.points;
      if (room.discardTakenMustOpenId === socket.id) {
        room.discardTakenMustOpenId = null;
      }
      sendHand(room, socket.id);
      publishState(code, room);
      return;
    }

    const rawMeldCards = meld.cards.map((c) =>
      c.isJokerSubstitute ? { id: c.id, suit: "JOKER", rank: "JOKER" } : c
    );
    const candidateCards = [...rawMeldCards, cardToAdd];
    const evalRes = evaluateMeldWithChoice(candidateCards, jokerChoice || null);

    if (!evalRes || !evalRes.valid) {
      return socket.emit(
        "onlineGameError",
        "Ova karta ne može ići u tu kombinaciju (u terci se džoker uzima tek kad su sva 4 znaka)."
      );
    }

    hand.splice(cardIdx, 1);
    meld.cards = evalRes.orderedCards;
    meld.points = evalRes.points;
    if (room.discardTakenMustOpenId === socket.id) {
      room.discardTakenMustOpenId = null;
    }

    if (hand.length === 0) {
      return settleRound(
        code,
        room,
        socket.id,
        isHandOutForPlayer(room, socket.id, false) ? "hand_out" : "normal_out"
      );
    }

    sendHand(room, socket.id);
    publishState(code, room);
  });

  socket.on("discardOnlineCard", (cardId) => {
    const code = socket.data.roomCode;
    const room = rooms[code];

    if (!room || !room.gameStarted || room.awaitingMatchDecision || hasActiveDisconnectGrace(code)) return;
    if (room.players[room.currentTurnIndex] !== socket.id) {
      return socket.emit("onlineGameError", "Nije tvoj potez.");
    }
    if (!room.hasDrawn) {
      return socket.emit("onlineGameError", "Prvo izvuci kartu.");
    }

    if (room.handCardTakenBy === socket.id) {
      const hand = room.hands[socket.id] || [];
      const idx = hand.findIndex((c) => c.id === cardId);
      if (idx < 0) {
        return socket.emit("onlineGameError", "Ta karta nije u tvojoj ruci.");
      }

      if (!room.handCardPlacedOnDeck && !room.handCard) {
        const [card] = hand.splice(idx, 1);
        room.handCard = card;
        room.handCardPlacedOnDeck = true;
        sendHand(room, socket.id);
        publishState(code, room);
        return;
      }

      room.handFailedPlayers[socket.id] = true;
      room.handCardTakenBy = null;
      room.handCardPlacedOnDeck = false;
      const [card] = hand.splice(idx, 1);
      room.discardPile.push(card);
      room.hasDrawn = false;

      if (hand.length === 0) {
        return settleRound(code, room, socket.id, "normal_out");
      }

      room.currentTurnIndex = (room.currentTurnIndex + 1) % room.players.length;
      sendHand(room, socket.id);
      startTurnTimer(code, room);
      return;
    }

    if (room.discardTakenMustOpenId === socket.id) {
      const hand = room.hands[socket.id] || [];
      const pickedCard = hand[hand.length - 1];
      if (pickedCard && pickedCard.id !== cardId) {
        return socket.emit(
          "onlineGameError",
          "Uzeo/la si odbačenu kartu — ako se ne otvaraš, moraš odbaciti tu uzetu kartu."
        );
      }
      room.discardTakenMustOpenId = null;
    }

    const hand = room.hands[socket.id] || [];
    const index = hand.findIndex((card) => card.id === cardId);

    if (index < 0) {
      return socket.emit("onlineGameError", "Ta karta nije u tvojoj ruci.");
    }

    const [card] = hand.splice(index, 1);
    room.discardPile.push(card);
    room.hasDrawn = false;

    if (hand.length === 0) {
      return settleRound(
        code,
        room,
        socket.id,
        isHandOutForPlayer(room, socket.id, false) ? "hand_out" : "normal_out"
      );
    }

    room.currentTurnIndex = (room.currentTurnIndex + 1) % room.players.length;

    sendHand(room, socket.id);
    startTurnTimer(code, room);
  });

  socket.on("disconnect", () => {
    const code = socket.data.roomCode;
    const prof = socketProfiles[socket.id];
    const disconnectedPlayerId = prof ? prof.playerId : null;
    delete socketProfiles[socket.id];

    const room = rooms[code];
    if (!room) return;

    if (room.isAiRoom) {
      clearTimers(room);
      clearRoomDisconnectGraces(code);
      delete rooms[code];
      return;
    }

    if (room.gameStarted && !room.awaitingMatchDecision && room.players.includes(socket.id)) {
      if (room.turnTimer) {
        clearInterval(room.turnTimer);
        room.turnTimer = null;
      }
      if (room.aiTimeout) {
        clearTimeout(room.aiTimeout);
        room.aiTimeout = null;
      }

      const remainingHumans = room.players.filter(
        (pid) => pid !== socket.id && !isAiPlayer(room, pid)
      );

      if (remainingHumans.length === 1) {
        const winnerSocketId = remainingHumans[0];
        const endsAt = Date.now() + DISCONNECT_GRACE_SECONDS * 1000;
        clearDisconnectGrace(code, socket.id);

        const emitTick = () => {
          const secondsLeft = Math.max(0, Math.ceil((endsAt - Date.now()) / 1000));
          io.to(code).emit("onlineDisconnectGrace", {
            disconnectedSocketId: socket.id,
            disconnectedPlayerId,
            winnerId: winnerSocketId,
            secondsLeft
          });
        };

        emitTick();
        const interval = setInterval(emitTick, 1000);
        const timeout = setTimeout(() => {
          clearDisconnectGrace(code, socket.id);
          if (!rooms[code] || !room.gameStarted || room.awaitingMatchDecision) return;

          const idx = room.players.indexOf(socket.id);
          if (idx >= 0) {
            room.players.splice(idx, 1);
            delete room.hands[socket.id];
            delete room.opened[socket.id];
            delete room.ready[socket.id];
            delete room.scores[socket.id];
          }

          awardWinByForfeit(code, room, winnerSocketId, disconnectedPlayerId || socket.id);
        }, DISCONNECT_GRACE_SECONDS * 1000);

        disconnectGraceTimers[getGraceKey(code, socket.id)] = {
          timeout,
          interval,
          endsAt,
          roomCode: code,
          playerId: socket.id
        };
        publishState(code, room);
        return;
      }
    }

    const oldIndex = room.players.indexOf(socket.id);
    room.players = room.players.filter((id) => id !== socket.id);
    delete room.hands[socket.id];
    delete room.opened[socket.id];
    delete room.ready[socket.id];
    delete room.scores[socket.id];

    if (room.isPresetRoom) {
      if (!room.players.length) {
        clearTimers(room);
        clearRoomDisconnectGraces(code);
        room.host = null;
        room.gameStarted = false;
        room.awaitingMatchDecision = false;
      } else {
        if (room.host === socket.id) {
          room.host = room.players[0];
          room.ready[room.host] = true;
        }
        if (room.gameStarted && oldIndex >= 0) {
          if (oldIndex < room.currentTurnIndex) room.currentTurnIndex--;
          if (room.currentTurnIndex >= room.players.length) room.currentTurnIndex = 0;
          if (room.players.length < 2) {
            clearTimers(room);
            room.gameStarted = false;
          } else {
            startTurnTimer(code, room);
          }
        } else {
          publishRoomLobby(code, room);
        }
      }
      emitPresetRoomsList();
      return;
    }

    if (!room.players.some((id) => !isAiPlayer(room, id))) {
      clearTimers(room);
      clearRoomDisconnectGraces(code);
      delete rooms[code];
      return;
    }

    if (room.host === socket.id) {
      room.host = room.players.find((id) => !isAiPlayer(room, id)) || room.players[0];
      room.ready[room.host] = true;
    }

    if (room.gameStarted && oldIndex >= 0) {
      if (oldIndex < room.currentTurnIndex) {
        room.currentTurnIndex--;
      }
      if (room.currentTurnIndex >= room.players.length) {
        room.currentTurnIndex = 0;
      }

      if (room.players.length < 2) {
        clearTimers(room);
        io.to(code).emit(
          "onlineGameError",
          "Drugi igrač se odspojio. Partija je zaustavljena."
        );
        room.gameStarted = false;
      } else {
        startTurnTimer(code, room);
      }
    } else {
      publishRoomLobby(code, room);
    }
  });
});

ensurePresetRooms();

const PORT = Number(process.env.PORT) || 3000;
initDbAndLoad();
server.listen(PORT, () => {
  console.log(`RemiHR51 server radi na portu ${PORT}`);
});
