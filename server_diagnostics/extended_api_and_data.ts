// Расширенные дымовые проверки API (публичные, негативные 4xx, защита RBAC) и read-only аудит целостности БД.
import assert from "node:assert/strict";
import type { DiagnosticSuiteDef } from "./types.ts";

async function fetchRaw(baseUrl: string, path: string, init?: RequestInit) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  try {
    const res = await fetch(`${baseUrl}${path}`, { ...init, signal: controller.signal });
    const text = await res.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return { status: res.status, text, json };
  } finally {
    clearTimeout(timer);
  }
}

export function buildExtendedApiAndDataSuites(ctx: any): DiagnosticSuiteDef[] {
  const extraPublicGets = [
    "/api/fixtures?compact=1",
    "/api/fixtures?compact=1&includeCommentator=1",
    "/api/coaches",
    "/api/awards/round",
    "/api/awards/month",
    "/api/awards/season",
    "/api/season/rotation-preview",
    "/api/stats/analytics",
    "/api/stats/var-esk",
    "/api/stats/attendance",
    "/api/stats/records",
    "/api/fan-awards",
    "/api/fan-awards/leaderboard",
    "/api/fines/fair-play",
    "/api/tv/current",
    "/api/regulations/rpl",
    "/api/players/search?q=__unlikely_xyz_999__",
    "/api/coaches/search?q=__unlikely_xyz_999__",
  ];

  const rbacGets = [
    "/api/admin/channels",
    "/api/admin/channels/preview",
    "/api/admin/ai-history",
    "/api/admin/board-goals",
    "/api/admin/camps",
    "/api/admin/coach-requests",
    "/api/admin/wrapped/config",
    "/api/admin/platform-stats",
    "/api/admin/squad-edit-requests",
    "/api/admin/telegram/commands",
    "/api/club/fines",
    "/api/club/transfer-requests",
    "/api/club/drama",
  ];

  return [
    {
      id: "api_public_extended",
      title: "Расширенный дымовой тест публичных API",
      description: "Все дополнительные публичные GET-эндпоинты: награды, аналитика, VAR/ЭСК, рекорды, Fair Play, ТВ-шоу, компактные матчи.",
      checks: extraPublicGets.map((ep) => ({
        name: `GET ${ep}`,
        run: async (baseUrl: string) => {
          const { status, json } = await fetchRaw(baseUrl, ep);
          assert.equal(status, 200, `Ожидался статус 200, получен ${status}`);
          assert.notEqual(json, null, "Ответ не является валидным JSON");
        },
      })),
    },
    {
      id: "api_negative_4xx",
      title: "Негативные проверки API (без 500)",
      description: "Несуществующие ID игроков, клубов, стадионов, тренеров, выпусков ТВ и пустой логин не должны вызывать ошибку 500.",
      checks: [
        {
          name: "GET /api/stadiums/missing → 4xx",
          run: async (baseUrl: string) => {
            const { status } = await fetchRaw(baseUrl, "/api/stadiums/__missing_stadium_id__");
            assert.ok(status >= 400 && status < 500, `Ожидался 4xx, получен ${status}`);
          },
        },
        {
          name: "GET /api/player/missing/stats → 4xx",
          run: async (baseUrl: string) => {
            const { status } = await fetchRaw(baseUrl, "/api/player/__missing_id__/stats");
            assert.ok(status >= 400 && status < 500, `Ожидался 4xx, получен ${status}`);
          },
        },
        {
          name: "GET /api/team/missing/stats → 4xx",
          run: async (baseUrl: string) => {
            const { status } = await fetchRaw(baseUrl, "/api/team/__missing_id__/stats");
            assert.ok(status >= 400 && status < 500, `Ожидался 4xx, получен ${status}`);
          },
        },
        {
          name: "GET /api/coach/missing → 4xx",
          run: async (baseUrl: string) => {
            const { status } = await fetchRaw(baseUrl, "/api/coach/__missing_team__");
            assert.ok(status >= 400 && status < 500, `Ожидался 4xx, получен ${status}`);
          },
        },
        {
          name: "GET /api/coach-profile/missing/stats → 4xx",
          run: async (baseUrl: string) => {
            const { status } = await fetchRaw(baseUrl, "/api/coach-profile/__missing_id__/stats");
            assert.ok(status >= 400 && status < 500, `Ожидался 4xx, получен ${status}`);
          },
        },
        {
          name: "GET /api/tv/episodes/missing → 4xx",
          run: async (baseUrl: string) => {
            const { status } = await fetchRaw(baseUrl, "/api/tv/episodes/__missing_ep__");
            assert.ok(status >= 400 && status < 500, `Ожидался 4xx, получен ${status}`);
          },
        },
        {
          name: "GET /api/table/nonexistent → не 500 и валидный JSON",
          run: async (baseUrl: string) => {
            const { status, json } = await fetchRaw(baseUrl, "/api/table/__nonexistent_comp__");
            assert.ok(status < 500, `Сервер вернул ${status}`);
            assert.notEqual(json, null);
          },
        },
        {
          name: "POST /api/login с пустым телом {} → 4xx",
          run: async (baseUrl: string) => {
            const { status } = await fetchRaw(baseUrl, "/api/login", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: "{}",
            });
            assert.ok(status >= 400 && status < 500, `Ожидался 4xx, получен ${status}`);
          },
        },
      ],
    },
    {
      id: "api_rbac_extended",
      title: "Расширенная защита прав доступа (RBAC)",
      description: "Блокировка закрытых админских и клубных маршрутов (включая опасный database/wipe) без авторизации.",
      checks: [
        ...rbacGets.map((ep) => ({
          name: `Защита GET ${ep} (401/403 без входа)`,
          run: async (baseUrl: string) => {
            const { status } = await fetchRaw(baseUrl, ep);
            assert.ok(status === 401 || status === 403, `Ожидался 401/403, получен ${status}`);
          },
        })),
        {
          name: "Защита POST /api/admin/database/wipe (401/403 без входа)",
          run: async (baseUrl: string) => {
            const { status } = await fetchRaw(baseUrl, "/api/admin/database/wipe", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: "{}",
            });
            assert.ok(status === 401 || status === 403, `Ожидался 401/403, получен ${status}`);
          },
        },
      ],
    },
    {
      id: "data_integrity",
      title: "Целостность живой базы данных (только чтение)",
      description: "Поиск дубликатов ID, битых счетов, «сиротских» матчей, отрицательных/NaN бюджетов, самоаренд и проблем таблицы ФНЛ.",
      checks: [
        {
          name: "Нет дубликатов ID среди клубов (db.teams)",
          run: () => {
            const teams = ctx.db?.teams || [];
            assert.ok(Array.isArray(teams) && teams.length > 0, "Список команд пуст");
            const ids = teams.map((t: any) => t?.id).filter(Boolean);
            assert.equal(new Set(ids).size, ids.length, "Обнаружены дубликаты ID клубов");
          },
        },
        {
          name: "Нет дубликатов ID среди игроков (db.players)",
          run: () => {
            const players = ctx.db?.players || [];
            const ids = players.map((p: any) => p?.id).filter(Boolean);
            assert.equal(new Set(ids).size, ids.length, "Обнаружены дубликаты ID игроков");
          },
        },
        {
          name: "Нет дубликатов ID среди матчей (db.fixtures)",
          run: () => {
            const fixtures = ctx.db?.fixtures || [];
            const ids = fixtures.map((f: any) => f?.id).filter(Boolean);
            assert.equal(new Set(ids).size, ids.length, "Обнаружены дубликаты ID матчей");
          },
        },
        {
          name: "Нет клубов с NaN или отрицательным бюджетом",
          run: () => {
            const bad = (ctx.db?.teams || []).filter(
              (t: any) => t?.budget !== undefined && (Number.isNaN(Number(t.budget)) || !Number.isFinite(Number(t.budget)) || Number(t.budget) < 0)
            );
            assert.equal(bad.length, 0, `Проблемные бюджеты: ${bad.slice(0, 3).map((t: any) => t.name).join(", ")}`);
          },
        },
        {
          name: "Все завершённые матчи имеют корректный числовой счёт hg/ag >= 0",
          run: () => {
            const bad = (ctx.db?.fixtures || []).filter(
              (f: any) => f?.status === "done" && (typeof f.hg !== "number" || typeof f.ag !== "number" || !Number.isFinite(f.hg) || !Number.isFinite(f.ag) || f.hg < 0 || f.ag < 0)
            );
            assert.equal(bad.length, 0, `Матчи с битым счётом: ${bad.slice(0, 3).map((f: any) => f.id).join(", ")}`);
          },
        },
        {
          name: "Нет «сиротских» матчей со ссылкой на несуществующие клубы",
          run: () => {
            const teamIds = new Set((ctx.db?.teams || []).map((t: any) => t?.id));
            const bad = (ctx.db?.fixtures || []).filter(
              (f: any) =>
                f &&
                ((f.home && !teamIds.has(f.home) && !String(f.home).startsWith("nt_")) ||
                  (f.away && !teamIds.has(f.away) && !String(f.away).startsWith("nt_")))
            );
            assert.equal(bad.length, 0, `Найдены матчи с неизвестным клубом: ${bad.slice(0, 3).map((f: any) => f.id).join(", ")}`);
          },
        },
        {
          name: "Нет дубликатов игроков в заявках клубов (db.squads)",
          run: () => {
            const dups: string[] = [];
            for (const [tid, list] of Object.entries(ctx.db?.squads || {}) as any[]) {
              if (Array.isArray(list) && new Set(list).size !== list.length) dups.push(tid);
            }
            assert.equal(dups.length, 0, `Дубликаты в заявках: ${dups.slice(0, 5).join(", ")}`);
          },
        },
        {
          name: "Нет дубликатов игроков в сохранённых составах (db.lineups)",
          run: () => {
            const dups: string[] = [];
            for (const [key, lu] of Object.entries(ctx.db?.lineups || {}) as any[]) {
              const all = [
                ...(Array.isArray(lu?.starters) ? lu.starters : []),
                ...(Array.isArray(lu?.bench) ? lu.bench : []),
              ];
              if (new Set(all).size !== all.length) dups.push(key);
            }
            assert.equal(dups.length, 0, `Дубликаты в составах: ${dups.slice(0, 5).join(", ")}`);
          },
        },
        {
          name: "Нет игроков в аренде у самого себя (loanFrom === teamId)",
          run: () => {
            const bad = (ctx.db?.players || []).filter((p: any) => p?.loanFrom && p.loanFrom === p.teamId);
            assert.equal(bad.length, 0, `Самоаренды: ${bad.slice(0, 3).map((p: any) => p.name).join(", ")}`);
          },
        },
        {
          name: "Все клубы и игроки имеют непустые id и name",
          run: () => {
            const badTeams = (ctx.db?.teams || []).filter((t: any) => !t?.id || !String(t?.name || "").trim());
            const badPlayers = (ctx.db?.players || []).filter((p: any) => !p?.id || !String(p?.name || "").trim());
            assert.equal(badTeams.length, 0, `Клубы без id/name: ${badTeams.length}`);
            assert.equal(badPlayers.length, 0, `Игроки без id/name: ${badPlayers.length}`);
          },
        },
        {
          name: "Таблица ФНЛ: корректность И/В/Н/П/О и сортировки",
          run: () => {
            const seasons = ctx.getAvailableSeasons();
            const rows = ctx.getTableForSeason("fnl", seasons[0] || "2026/27");
            assert.ok(Array.isArray(rows) && rows.length > 0, "Таблица ФНЛ пуста");
            for (let i = 0; i < rows.length; i++) {
              const r: any = rows[i];
              assert.equal(r.p, r.w + r.d + r.l, `Несовпадение игр у ${r.name}`);
              assert.equal(r.pts, r.w * 3 + r.d, `Несовпадение очков у ${r.name}`);
              if (i > 0) {
                const prev: any = rows[i - 1];
                assert.ok(
                  prev.pts > r.pts ||
                    (prev.pts === r.pts && prev.gf - prev.ga > r.gf - r.ga) ||
                    (prev.pts === r.pts && prev.gf - prev.ga === r.gf - r.ga && prev.gf >= r.gf),
                  `Нарушен порядок ФНЛ: ${prev.name} и ${r.name}`
                );
              }
            }
          },
        },
        {
          name: "Компактный API /api/fixtures?compact=1&includeCommentator=1 отдаёт нужные поля без мусора",
          run: async (baseUrl: string) => {
            const { status, json } = await fetchRaw(baseUrl, "/api/fixtures?compact=1&includeCommentator=1");
            assert.equal(status, 200);
            assert.ok(Array.isArray(json) && json.length > 0, "Список матчей пуст");
            const sample = json[0];
            assert.ok(sample.id && sample.home && sample.away && sample.status);
          },
        },
      ],
    },
  ];
}
