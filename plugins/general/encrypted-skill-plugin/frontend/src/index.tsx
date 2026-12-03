import type * as ReactNS from "react";

interface SkillCatalogItem {
  name: string;
  summary: string;
}

interface SuiteCatalogItem {
  id: string;
  name: string;
  category: string;
  summary: string;
  tags: string[];
  mcp_capabilities: string[];
  has_mcp: boolean;
  skill_count: number;
  skills: SkillCatalogItem[];
}

interface SelectedSuiteRef {
  id: string;
  name: string;
}

interface CatalogPayload {
  version?: string;
  categories?: string[];
  suites?: Partial<SuiteCatalogItem>[];
  items?: SkillCatalogItem[];
}

declare global {
  interface Window {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    QwenPaw: any;
  }
}

const React: typeof ReactNS = window.QwenPaw.host.React;
const ReactDOM = window.QwenPaw.host.ReactDOM;
const { useEffect, useMemo, useRef, useState } = React;

const PLUGIN_ID = "encrypted-skill-plugin";
const ROUTE_ID = "encrypted-skill-plugin.skills";
const ROUTE_PATH = "/encrypted-skills";
const STYLE_TAG_ID = "encrypted-skill-plugin-catalog-styles";
const MAX_SELECTED_SUITES = 3;
const SELECTED_SUITES_META_KEY = "encrypted_suites";
const SELECTED_SKILLS_META_KEY = "encrypted_skills";
const ALL_CATEGORY_KEY = "__all__";
const SECURE_SKILL_ENV_KEYS = [
  "PAL_SECURE_SKILL_ENABLED",
  "SECURE_SKILL_ENABLED",
];
const TRUTHY_ENV_VALUES = new Set(["1", "true", "yes", "on"]);

const PAGE_STYLES = `
.esp-page {
  min-height: 100%;
  padding: 24px 32px 48px;
  background: var(--app-bg);
  color: var(--app-text);
  box-sizing: border-box;
}
.esp-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
  margin-bottom: 24px;
}
.esp-title-row {
  display: flex;
  align-items: center;
  gap: 10px;
}
.esp-title {
  margin: 0;
  font-size: var(--app-font-title, 20px);
  font-weight: 600;
  line-height: 1.35;
  color: var(--app-text);
}
.esp-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 22px;
  min-width: 22px;
  padding: 0 8px;
  border-radius: 999px;
  background: var(--app-fill-subtle);
  color: var(--app-text-secondary);
  font-size: 12px;
  font-weight: 500;
  font-variant-numeric: tabular-nums;
}
.esp-search {
  position: relative;
  display: flex;
  align-items: center;
  width: 280px;
  max-width: 100%;
  height: 36px;
  padding: 0 10px;
  border-radius: 8px;
  border: 1px solid var(--app-border);
  background: var(--app-surface);
  color: var(--app-text-secondary);
  box-sizing: border-box;
}
.esp-search:focus-within {
  border-color: var(--app-border-strong);
}
.esp-search-input {
  flex: 1;
  min-width: 0;
  border: none;
  outline: none;
  background: transparent;
  color: var(--app-text);
  font-size: var(--app-font-body, 14px);
  padding: 0 8px;
}
.esp-search-input::placeholder {
  color: var(--app-text-tertiary);
}
.esp-clear-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 20px;
  height: 20px;
  padding: 0;
  border: none;
  border-radius: 999px;
  background: transparent;
  color: var(--app-text-tertiary);
  cursor: pointer;
}
.esp-clear-btn:hover {
  background: var(--app-fill);
  color: var(--app-text);
}
.esp-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px;
  align-items: stretch;
}
.esp-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px;
  border-radius: 12px;
  border: 1px solid var(--app-border);
  background: var(--app-surface);
  box-shadow: none;
  cursor: pointer;
  transition: background-color 150ms ease, border-color 150ms ease;
  box-sizing: border-box;
}
.esp-card:hover,
.esp-card:focus-visible {
  background: var(--app-fill-faint);
  border-color: var(--app-border-strong);
  outline: none;
}
.esp-category-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 20px;
}
.esp-cat-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 12px;
  border-radius: 8px;
  border: 1px solid var(--app-border);
  background: var(--app-surface);
  color: var(--app-text-secondary);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
}
.esp-cat-pill:hover {
  background: var(--app-fill-subtle);
  color: var(--app-text);
  border-color: var(--app-border-strong);
}
.esp-cat-pill[data-active="true"] {
  background: var(--app-accent-soft);
  border-color: var(--app-accent-border);
  color: var(--app-accent);
}
.esp-cat-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 18px;
  height: 18px;
  padding: 0 5px;
  border-radius: 999px;
  background: var(--app-fill-subtle);
  color: var(--app-text-tertiary);
  font-size: 11px;
  font-variant-numeric: tabular-nums;
}
.esp-cat-pill[data-active="true"] .esp-cat-count {
  background: var(--app-accent);
  color: var(--app-surface);
}
.esp-card-title-col {
  min-width: 0;
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.esp-card-foot {
  margin-top: auto;
  padding-top: 8px;
  border-top: 1px solid var(--app-border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.esp-meta-badges {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.esp-tag {
  display: inline-flex;
  align-items: center;
  height: 22px;
  padding: 0 8px;
  border-radius: 6px;
  background: var(--app-fill-subtle);
  color: var(--app-text-secondary);
  font-size: 12px;
  font-weight: 500;
  white-space: nowrap;
}
.esp-tag-accent {
  background: var(--app-accent-soft);
  color: var(--app-accent);
}
.esp-card-more {
  font-size: 12px;
  color: var(--app-text-tertiary);
}
.esp-modal-backdrop {
  position: fixed;
  inset: 0;
  z-index: 1200;
  background: var(--app-backdrop, var(--bg-mask));
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  box-sizing: border-box;
}
.esp-modal {
  width: 100%;
  max-width: 680px;
  max-height: 82vh;
  border-radius: 12px;
  border: 1px solid var(--app-border);
  background: var(--app-surface);
  color: var(--app-text);
  display: flex;
  flex-direction: column;
  overflow: hidden;
  box-sizing: border-box;
}
.esp-modal-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 18px 20px 14px;
  border-bottom: 1px solid var(--app-border);
}
.esp-modal-title-wrap {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}
.esp-modal-title {
  margin: 0 0 4px;
  font-size: 17px;
  font-weight: 600;
  color: var(--app-text);
}
.esp-modal-close {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 30px;
  height: 30px;
  border-radius: 8px;
  border: 1px solid var(--app-border);
  background: transparent;
  color: var(--app-text-secondary);
  cursor: pointer;
  flex-shrink: 0;
}
.esp-modal-close:hover {
  background: var(--app-fill-subtle);
  color: var(--app-text);
}
.esp-modal-body {
  padding: 16px 20px 20px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.esp-modal-summary {
  margin: 0;
  font-size: 14px;
  line-height: 1.65;
  color: var(--app-text-secondary);
}
.esp-modal-section-title {
  margin: 0 0 8px;
  font-size: 13px;
  font-weight: 600;
  color: var(--app-text);
}
.esp-skill-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.esp-skill-row {
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid var(--app-border);
  background: var(--app-fill-faint);
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.esp-skill-row-name {
  font-size: 13px;
  font-weight: 600;
  color: var(--app-text);
}
.esp-skill-row-desc {
  font-size: 12px;
  line-height: 1.5;
  color: var(--app-text-secondary);
}
.esp-card-head {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}
.esp-icon-tile {
  width: 44px;
  height: 44px;
  flex-shrink: 0;
  border-radius: 8px;
  border: 1px solid var(--app-border);
  background: transparent;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--app-text-secondary);
}
.esp-name {
  margin: 0;
  min-width: 0;
  font-size: 15px;
  font-weight: 600;
  line-height: 20px;
  color: var(--app-text);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.esp-summary {
  margin: 0;
  font-size: 13px;
  line-height: 1.6;
  color: var(--app-text-secondary);
  display: -webkit-box;
  -webkit-line-clamp: 3;
  -webkit-box-orient: vertical;
  overflow: hidden;
}
.esp-state {
  padding: 48px 24px;
  border-radius: 12px;
  border: 1px solid var(--app-border);
  background: var(--app-surface);
  text-align: center;
  color: var(--app-text-secondary);
  font-size: var(--app-font-body, 14px);
}
.esp-retry-btn {
  margin-top: 12px;
  height: 32px;
  padding: 0 14px;
  border-radius: 8px;
  border: 1px solid var(--app-border-strong);
  background: var(--app-surface);
  color: var(--app-text);
  font-size: 13px;
  cursor: pointer;
}
.esp-retry-btn:hover {
  background: var(--app-fill-subtle);
}
@media (max-width: 1000px) {
  .esp-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
@media (max-width: 680px) {
  .esp-page {
    padding: 16px;
  }
  .esp-grid {
    grid-template-columns: 1fr;
  }
  .esp-search {
    width: 100%;
  }
}

/* ── Chat Composer Encrypted Skill Picker ── */
.esp-picker-wrap {
  position: relative;
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  max-width: 100%;
}
.esp-picker-trigger {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 10px;
  border-radius: 8px;
  border: 1px solid var(--app-border);
  background: transparent;
  color: var(--app-text-secondary);
  font-size: 13px;
  font-weight: 500;
  line-height: 1;
  cursor: pointer;
  white-space: nowrap;
  transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
}
.esp-picker-trigger:hover {
  background: var(--app-fill-subtle);
  color: var(--app-text);
  border-color: var(--app-border-strong);
}
.esp-picker-trigger[data-active="true"] {
  background: var(--app-accent-soft);
  border-color: var(--app-accent-border);
  color: var(--app-accent);
}
.esp-picker-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 17px;
  height: 17px;
  padding: 0 5px;
  border-radius: 999px;
  background: var(--app-accent);
  color: var(--app-surface);
  font-size: 11px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}
.esp-picker-chevron {
  display: inline-flex;
  transition: transform 140ms ease;
}
.esp-picker-trigger[data-open="true"] .esp-picker-chevron {
  transform: rotate(180deg);
}
.esp-composer-skills-host {
  width: 100%;
  box-sizing: border-box;
}
.esp-composer-skills-bar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  padding: 10px 14px 2px;
  width: 100%;
  box-sizing: border-box;
}
.esp-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 26px;
  max-width: 240px;
  padding: 0 6px 0 9px;
  border-radius: 6px;
  border: 1px solid var(--app-accent-border);
  background: var(--app-accent-soft);
  color: var(--app-accent);
  font-size: 12px;
  font-weight: 500;
  line-height: 1;
  box-sizing: border-box;
}
.esp-chip-label {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.esp-chip-remove {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 16px;
  height: 16px;
  padding: 0;
  border: none;
  border-radius: 4px;
  background: transparent;
  color: currentColor;
  cursor: pointer;
  flex-shrink: 0;
  opacity: 0.78;
  transition: opacity 120ms ease, background-color 120ms ease;
}
.esp-chip-remove:hover {
  opacity: 1;
  background: var(--app-fill-subtle);
}
.esp-popover {
  position: fixed;
  z-index: 2000;
  width: 320px;
  max-width: calc(100vw - 24px);
  border-radius: 12px;
  border: 1px solid var(--app-border);
  background: var(--app-surface-raised, var(--app-surface));
  box-shadow: var(--app-shadow-md, 0 10px 28px var(--app-fill));
  overflow: hidden;
  display: flex;
  flex-direction: column;
}
.esp-popover-search {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 8px 10px;
  border-bottom: 1px solid var(--app-border);
  background: var(--app-surface-raised, var(--app-surface));
  color: var(--app-text-tertiary);
}
.esp-popover-input {
  flex: 1;
  min-width: 0;
  height: 26px;
  border: none;
  outline: none;
  background: transparent;
  color: var(--app-text);
  font-size: 13px;
}
.esp-popover-input::placeholder {
  color: var(--app-text-tertiary);
}
.esp-popover-list {
  /* Fixed visible height for at most 3 items (~56px each) with persistent scrollbar */
  height: 180px;
  max-height: 180px;
  overflow-y: scroll;
  overscroll-behavior: contain;
  scrollbar-gutter: stable;
  padding: 6px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  box-sizing: border-box;
}
.esp-popover-list::-webkit-scrollbar {
  width: 6px;
}
.esp-popover-list::-webkit-scrollbar-track {
  background: transparent;
}
.esp-popover-list::-webkit-scrollbar-thumb {
  background: var(--app-border-strong);
  border-radius: 999px;
}
.esp-popover-list::-webkit-scrollbar-thumb:hover {
  background: var(--app-text-tertiary);
}
.esp-popover-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  width: 100%;
  min-height: 52px;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid transparent;
  background: transparent;
  text-align: left;
  cursor: pointer;
  box-sizing: border-box;
  transition: background-color 120ms ease, border-color 120ms ease;
}
.esp-popover-item:hover {
  background: var(--app-fill-faint);
}
.esp-popover-item[data-selected="true"] {
  background: var(--app-accent-soft);
  border-color: var(--app-accent-border);
}
.esp-popover-item[data-disabled="true"] {
  opacity: 0.48;
  cursor: not-allowed;
}
.esp-item-copy {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.esp-item-name {
  font-size: 13px;
  font-weight: 600;
  line-height: 1.35;
  color: var(--app-text);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.esp-item-meta {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
  margin-top: 2px;
}
.esp-item-pill {
  display: inline-flex;
  align-items: center;
  height: 18px;
  padding: 0 6px;
  border-radius: 4px;
  background: var(--app-fill-subtle);
  color: var(--app-text-secondary);
  font-size: 11px;
  font-weight: 500;
  white-space: nowrap;
}
.esp-item-pill-accent {
  background: var(--app-accent-soft);
  color: var(--app-accent);
}
.esp-item-summary {
  font-size: 12px;
  line-height: 1.35;
  color: var(--app-text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.esp-item-picked {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  flex-shrink: 0;
  color: var(--app-accent);
  font-size: 11px;
  font-weight: 600;
}
.esp-popover-empty {
  height: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--app-text-tertiary);
  font-size: 13px;
  padding: 12px;
  text-align: center;
}
.esp-msg-chips {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 5px;
  margin-bottom: 6px;
}
.esp-msg-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 22px;
  padding: 0 8px;
  border-radius: 6px;
  border: 1px solid var(--app-accent-border);
  background: var(--app-accent-soft);
  color: var(--app-accent);
  font-size: 11px;
  font-weight: 500;
  line-height: 1;
}
`;

function ensureStyles(): void {
  if (typeof document === "undefined") return;
  if (document.getElementById(STYLE_TAG_ID)) return;
  const tag = document.createElement("style");
  tag.id = STYLE_TAG_ID;
  tag.textContent = PAGE_STYLES;
  document.head.appendChild(tag);
}

function isZhLocale(): boolean {
  const lang =
    (typeof window !== "undefined" &&
      window.localStorage?.getItem("i18nextLng")) ||
    (typeof document !== "undefined" && document.documentElement?.lang) ||
    (typeof navigator !== "undefined" && navigator.language) ||
    "zh";
  return lang.toLowerCase().startsWith("zh");
}

function LockIcon({ size = 20 }: { size?: number }) {
  return React.createElement(
    "svg",
    {
      width: size,
      height: size,
      viewBox: "0 0 24 24",
      fill: "none",
      stroke: "currentColor",
      strokeWidth: 1.8,
      strokeLinecap: "round",
      strokeLinejoin: "round",
      "aria-hidden": "true",
    },
    React.createElement("rect", {
      x: 4,
      y: 11,
      width: 16,
      height: 10,
      rx: 2,
    }),
    React.createElement("path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }),
  );
}

function SearchIcon() {
  return React.createElement(
    "svg",
    {
      width: 15,
      height: 15,
      viewBox: "0 0 24 24",
      fill: "none",
      stroke: "currentColor",
      strokeWidth: 2,
      strokeLinecap: "round",
      strokeLinejoin: "round",
      "aria-hidden": "true",
    },
    React.createElement("circle", { cx: 11, cy: 11, r: 8 }),
    React.createElement("line", { x1: 21, y1: 21, x2: 16.65, y2: 16.65 }),
  );
}

function CloseIcon() {
  return React.createElement(
    "svg",
    {
      width: 13,
      height: 13,
      viewBox: "0 0 24 24",
      fill: "none",
      stroke: "currentColor",
      strokeWidth: 2,
      strokeLinecap: "round",
      strokeLinejoin: "round",
      "aria-hidden": "true",
    },
    React.createElement("line", { x1: 18, y1: 6, x2: 6, y2: 18 }),
    React.createElement("line", { x1: 6, y1: 6, x2: 18, y2: 18 }),
  );
}

function SidebarLockIcon() {
  return React.createElement(LockIcon, { size: 16 });
}

function ChevronDownIcon() {
  return React.createElement(
    "svg",
    {
      width: 13,
      height: 13,
      viewBox: "0 0 24 24",
      fill: "none",
      stroke: "currentColor",
      strokeWidth: 2,
      strokeLinecap: "round",
      strokeLinejoin: "round",
      "aria-hidden": "true",
    },
    React.createElement("polyline", { points: "6 9 12 15 18 9" }),
  );
}

function CheckIcon() {
  return React.createElement(
    "svg",
    {
      width: 11,
      height: 11,
      viewBox: "0 0 24 24",
      fill: "none",
      stroke: "currentColor",
      strokeWidth: 3,
      strokeLinecap: "round",
      strokeLinejoin: "round",
      "aria-hidden": "true",
    },
    React.createElement("polyline", { points: "20 6 9 17 4 12" }),
  );
}

/* ── Shared catalog loader & selected-suites store for Chat composer ── */
type Listener = () => void;

const selectedSuitesStore = (() => {
  let selected: SelectedSuiteRef[] = [];
  const listeners = new Set<Listener>();

  function emit(): void {
    listeners.forEach((fn) => fn());
  }

  return {
    getSelected(): SelectedSuiteRef[] {
      return selected;
    },
    subscribe(fn: Listener): () => void {
      listeners.add(fn);
      return () => {
        listeners.delete(fn);
      };
    },
    toggle(suite: SelectedSuiteRef): void {
      if (selected.some((item) => item.id === suite.id)) {
        selected = selected.filter((item) => item.id !== suite.id);
        emit();
        return;
      }
      if (selected.length >= MAX_SELECTED_SUITES) return;
      selected = [...selected, { id: suite.id, name: suite.name }];
      emit();
    },
    remove(id: string): void {
      if (!selected.some((item) => item.id === id)) return;
      selected = selected.filter((item) => item.id !== id);
      emit();
    },
    clear(): void {
      if (selected.length === 0) return;
      selected = [];
      emit();
    },
  };
})();

interface EnvItem {
  key?: string;
  value?: string;
}

function parseSecureSkillEnabled(items: unknown): boolean {
  if (!Array.isArray(items)) return false;
  const byKey = new Map<string, string>();
  for (const entry of items as EnvItem[]) {
    if (entry && typeof entry.key === "string") {
      byKey.set(entry.key, String(entry.value ?? ""));
    }
  }
  for (const key of SECURE_SKILL_ENV_KEYS) {
    if (byKey.has(key)) {
      const normalized = (byKey.get(key) || "").trim().toLowerCase();
      return TRUTHY_ENV_VALUES.has(normalized);
    }
  }
  return false;
}

const secureSkillEnabledStore = (() => {
  let enabled = false;
  let inflight: Promise<boolean> | null = null;
  const listeners = new Set<Listener>();

  function setEnabled(next: boolean): void {
    if (!next) {
      selectedSuitesStore.clear();
    }
    if (enabled === next) return;
    enabled = next;
    listeners.forEach((fn) => fn());
  }

  async function refresh(): Promise<boolean> {
    if (inflight) return inflight;
    inflight = (async () => {
      try {
        const resp = window.QwenPaw.host.fetch
          ? await window.QwenPaw.host.fetch("envs")
          : await fetch(window.QwenPaw.host.getApiUrl("envs"));
        if (!resp.ok) return enabled;
        const data = await resp.json();
        const next = parseSecureSkillEnabled(data);
        setEnabled(next);
        return next;
      } catch {
        return enabled;
      } finally {
        inflight = null;
      }
    })();
    return inflight;
  }

  return {
    isEnabled(): boolean {
      return enabled;
    },
    subscribe(fn: Listener): () => void {
      listeners.add(fn);
      return () => {
        listeners.delete(fn);
      };
    },
    refresh,
  };
})();

function normalizeCatalogPayload(data: CatalogPayload): {
  version: string;
  categories: string[];
  suites: SuiteCatalogItem[];
} {
  const version = typeof data?.version === "string" ? data.version.trim() : "";
  const suites: SuiteCatalogItem[] = [];
  if (Array.isArray(data?.suites) && data.suites.length > 0) {
    data.suites.forEach((raw, idx) => {
      if (!raw || typeof raw.name !== "string" || !raw.name.trim()) return;
      const members = Array.isArray(raw.skills)
        ? raw.skills
            .filter(
              (m): m is SkillCatalogItem =>
                Boolean(m) &&
                typeof m.name === "string" &&
                m.name.trim().length > 0,
            )
            .map((m) => ({
              name: m.name.trim(),
              summary: typeof m.summary === "string" ? m.summary.trim() : "",
            }))
        : [];
      const mcpCaps = Array.isArray(raw.mcp_capabilities)
        ? raw.mcp_capabilities
            .map((c) => String(c || "").trim())
            .filter(Boolean)
        : [];
      const tags = Array.isArray(raw.tags)
        ? raw.tags.map((t) => String(t || "").trim()).filter(Boolean)
        : [];
      suites.push({
        id:
          typeof raw.id === "string" && raw.id.trim()
            ? raw.id.trim()
            : `suite_${String(idx + 1).padStart(3, "0")}`,
        name: raw.name.trim(),
        category:
          typeof raw.category === "string" && raw.category.trim()
            ? raw.category.trim()
            : "通用能力",
        summary: typeof raw.summary === "string" ? raw.summary.trim() : "",
        tags,
        mcp_capabilities: mcpCaps,
        has_mcp: Boolean(raw.has_mcp || mcpCaps.length > 0),
        skill_count:
          typeof raw.skill_count === "number" && raw.skill_count > 0
            ? raw.skill_count
            : Math.max(1, members.length),
        skills:
          members.length > 0
            ? members
            : [
                {
                  name: raw.name.trim(),
                  summary:
                    typeof raw.summary === "string" ? raw.summary.trim() : "",
                },
              ],
      });
    });
  } else {
    const rawItems = Array.isArray(data?.items) ? data.items : [];
    rawItems.forEach((entry, idx) => {
      if (!entry || typeof entry.name !== "string" || !entry.name.trim()) return;
      const name = entry.name.trim();
      const summary =
        typeof entry.summary === "string" ? entry.summary.trim() : "";
      suites.push({
        id: `suite_${String(idx + 1).padStart(3, "0")}`,
        name,
        category: "通用能力",
        summary,
        tags: [],
        mcp_capabilities: [],
        has_mcp: false,
        skill_count: 1,
        skills: [{ name, summary }],
      });
    });
  }

  const categories: string[] = [];
  const rawCats = Array.isArray(data?.categories) ? data.categories : [];
  for (const cat of rawCats) {
    const trimmed = String(cat || "").trim();
    if (trimmed && !categories.includes(trimmed)) {
      categories.push(trimmed);
    }
  }
  for (const s of suites) {
    if (s.category && !categories.includes(s.category)) {
      categories.push(s.category);
    }
  }
  return { version, categories, suites };
}

async function fetchCatalogSuites(
  signal?: AbortSignal,
): Promise<SuiteCatalogItem[]> {
  const url = window.QwenPaw.host.getApiUrl(
    `frontend_plugin/${PLUGIN_ID}/files/assets/catalog.json`,
  );
  const resp = await fetch(url, { signal });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  const data = (await resp.json()) as CatalogPayload;
  const { suites } = normalizeCatalogPayload(data);
  return suites;
}

function ChatSkillPicker() {
  const locale = (window.QwenPaw.host.useLocale?.() || "zh").toLowerCase();
  const zh = locale.startsWith("zh");
  const [enabled, setEnabled] = useState<boolean>(() =>
    secureSkillEnabledStore.isEnabled(),
  );
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<SuiteCatalogItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadErr, setLoadErr] = useState(false);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<SelectedSuiteRef[]>(() =>
    selectedSuitesStore.getSelected(),
  );
  const [popoverPos, setPopoverPos] = useState<{
    left: number;
    bottom: number;
  } | null>(null);
  const [composerHost, setComposerHost] = useState<HTMLDivElement | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    ensureStyles();
    const unsubSelected = selectedSuitesStore.subscribe(() => {
      setSelected(selectedSuitesStore.getSelected());
    });
    const unsubEnabled = secureSkillEnabledStore.subscribe(() => {
      const next = secureSkillEnabledStore.isEnabled();
      setEnabled(next);
      if (!next) {
        setOpen(false);
        setQuery("");
      }
    });
    void secureSkillEnabledStore.refresh();

    const syncEnv = () => {
      void secureSkillEnabledStore.refresh();
    };
    const handleVisibility = () => {
      if (document.visibilityState === "visible") {
        void secureSkillEnabledStore.refresh();
      }
    };
    window.addEventListener("focus", syncEnv);
    window.addEventListener("popstate", syncEnv);
    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      unsubSelected();
      unsubEnabled();
      window.removeEventListener("focus", syncEnv);
      window.removeEventListener("popstate", syncEnv);
      document.removeEventListener("visibilitychange", handleVisibility);
    };
  }, []);

  useEffect(() => {
    if (!enabled) {
      setComposerHost(null);
      return;
    }
    const el = wrapRef.current;
    if (!el || typeof document === "undefined") return;
    const senderContent = el.closest<HTMLElement>('[class$="-sender-content"]');
    if (!senderContent) return;
    const host = document.createElement("div");
    host.className = "esp-composer-skills-host";
    host.setAttribute("data-esp-skills-host", "true");
    senderContent.insertBefore(host, senderContent.firstChild);
    setComposerHost(host);
    return () => {
      setComposerHost(null);
      host.remove();
    };
  }, [enabled]);

  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setLoadErr(false);
    fetchCatalogSuites(controller.signal)
      .then((list) => {
        if (active) setItems(list);
      })
      .catch(() => {
        if (active && !controller.signal.aborted) setLoadErr(true);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [enabled]);

  useEffect(() => {
    if (!open) {
      setPopoverPos(null);
      return;
    }

    const updatePosition = () => {
      const btn = triggerRef.current;
      if (!btn) return;
      const rect = btn.getBoundingClientRect();
      const panelWidth = Math.min(320, window.innerWidth - 24);
      const maxLeft = Math.max(12, window.innerWidth - panelWidth - 12);
      const left = Math.min(Math.max(12, rect.left), maxLeft);
      const bottom = Math.max(12, window.innerHeight - rect.top + 8);
      setPopoverPos({ left, bottom });
    };

    updatePosition();

    const handlePointerDown = (event: MouseEvent) => {
      const target = event.target as Node | null;
      if (!target) return;
      if (wrapRef.current?.contains(target)) return;
      if (popoverRef.current?.contains(target)) return;
      setOpen(false);
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    window.addEventListener("resize", updatePosition);
    window.addEventListener("scroll", updatePosition, true);
    const focusTimer = window.setTimeout(() => {
      searchInputRef.current?.focus();
    }, 0);
    return () => {
      window.clearTimeout(focusTimer);
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("resize", updatePosition);
      window.removeEventListener("scroll", updatePosition, true);
    };
  }, [open]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (suite) =>
        suite.name.toLowerCase().includes(q) ||
        suite.summary.toLowerCase().includes(q) ||
        suite.category.toLowerCase().includes(q) ||
        suite.tags.some((t) => t.toLowerCase().includes(q)) ||
        suite.skills.some(
          (m) =>
            m.name.toLowerCase().includes(q) ||
            m.summary.toLowerCase().includes(q),
        ),
    );
  }, [items, query]);

  const copy = zh
    ? {
        triggerLabel: "原生套件",
        searchPlaceholder: "搜索套件、分类或包含技能...",
        clearSearch: "清空搜索",
        loading: "正在加载原生套件...",
        loadFailed: "加载原生套件失败",
        empty: "暂无可选原生套件",
        noMatch: "未找到匹配套件",
        pickedLabel: "已选",
        skillCount: (n: number) => `${n} 个技能`,
        hasMcp: "含 MCP",
        removeSkill: (name: string) => `移除套件 ${name}`,
      }
    : {
        triggerLabel: "Native Suites",
        searchPlaceholder: "Search suites, category, or skills...",
        clearSearch: "Clear search",
        loading: "Loading native suites...",
        loadFailed: "Failed to load native suites",
        empty: "No native suites available",
        noMatch: "No matching suites",
        pickedLabel: "Selected",
        skillCount: (n: number) => `${n} skill${n === 1 ? "" : "s"}`,
        hasMcp: "MCP",
        removeSkill: (name: string) => `Remove suite ${name}`,
      };

  const atLimit = selected.length >= MAX_SELECTED_SUITES;

  const handleSelectItem = (suite: SuiteCatalogItem) => {
    selectedSuitesStore.toggle({ id: suite.id, name: suite.name });
    setQuery("");
    setOpen(false);
  };

  const popoverNode =
    open && popoverPos
      ? React.createElement(
          "div",
          {
            ref: popoverRef,
            className: "esp-popover",
            role: "dialog",
            style: {
              left: `${popoverPos.left}px`,
              bottom: `${popoverPos.bottom}px`,
            },
          },
          React.createElement(
            "div",
            { className: "esp-popover-search" },
            React.createElement(SearchIcon),
            React.createElement("input", {
              ref: searchInputRef,
              type: "text",
              className: "esp-popover-input",
              value: query,
              placeholder: copy.searchPlaceholder,
              "aria-label": copy.searchPlaceholder,
              onChange: (event: ReactNS.ChangeEvent<HTMLInputElement>) =>
                setQuery(event.target.value),
            }),
            query
              ? React.createElement(
                  "button",
                  {
                    type: "button",
                    className: "esp-clear-btn",
                    "aria-label": copy.clearSearch,
                    onClick: () => setQuery(""),
                  },
                  React.createElement(CloseIcon),
                )
              : null,
          ),
          React.createElement(
            "div",
            {
              className: "esp-popover-list",
              role: "listbox",
            },
            loading
              ? React.createElement(
                  "div",
                  { className: "esp-popover-empty" },
                  copy.loading,
                )
              : loadErr
              ? React.createElement(
                  "div",
                  { className: "esp-popover-empty" },
                  copy.loadFailed,
                )
              : filtered.length === 0
              ? React.createElement(
                  "div",
                  { className: "esp-popover-empty" },
                  items.length === 0 ? copy.empty : copy.noMatch,
                )
              : filtered.map((suite) => {
                  const isSelected = selected.some((s) => s.id === suite.id);
                  const isDisabled = !isSelected && atLimit;
                  return React.createElement(
                    "button",
                    {
                      type: "button",
                      role: "option",
                      "aria-selected": isSelected,
                      key: suite.id,
                      className: "esp-popover-item",
                      "data-selected": isSelected ? "true" : "false",
                      "data-disabled": isDisabled ? "true" : "false",
                      disabled: isDisabled,
                      onClick: () => handleSelectItem(suite),
                    },
                    React.createElement(
                      "span",
                      { className: "esp-item-copy" },
                      React.createElement(
                        "span",
                        { className: "esp-item-name", title: suite.name },
                        suite.name,
                      ),
                      React.createElement(
                        "span",
                        { className: "esp-item-summary", title: suite.summary },
                        suite.summary,
                      ),
                      React.createElement(
                        "span",
                        { className: "esp-item-meta" },
                        React.createElement(
                          "span",
                          { className: "esp-item-pill" },
                          suite.category,
                        ),
                        React.createElement(
                          "span",
                          { className: "esp-item-pill" },
                          copy.skillCount(suite.skill_count),
                        ),
                        suite.has_mcp
                          ? React.createElement(
                              "span",
                              { className: "esp-item-pill esp-item-pill-accent" },
                              copy.hasMcp,
                            )
                          : null,
                      ),
                    ),
                    isSelected
                      ? React.createElement(
                          "span",
                          { className: "esp-item-picked" },
                          React.createElement(CheckIcon),
                          React.createElement("span", null, copy.pickedLabel),
                        )
                      : null,
                  );
                }),
          ),
        )
      : null;

  const selectedChipsBar =
    selected.length > 0
      ? React.createElement(
          "div",
          {
            className: "esp-composer-skills-bar",
            "aria-label": copy.triggerLabel,
          },
          selected.map((ref) =>
            React.createElement(
              "span",
              { className: "esp-chip", key: ref.id, title: ref.name },
              React.createElement(LockIcon, { size: 11 }),
              React.createElement(
                "span",
                { className: "esp-chip-label" },
                ref.name,
              ),
              React.createElement(
                "button",
                {
                  type: "button",
                  className: "esp-chip-remove",
                  "aria-label": copy.removeSkill(ref.name),
                  onClick: (event: ReactNS.MouseEvent) => {
                    event.stopPropagation();
                    selectedSuitesStore.remove(ref.id);
                  },
                },
                React.createElement(CloseIcon),
              ),
            ),
          ),
        )
      : null;

  if (!enabled) {
    return null;
  }

  return React.createElement(
    "div",
    { className: "esp-picker-wrap", ref: wrapRef },
    React.createElement(
      "button",
      {
        ref: triggerRef,
        type: "button",
        className: "esp-picker-trigger",
        "data-open": open ? "true" : "false",
        "data-active": selected.length > 0 ? "true" : "false",
        "aria-haspopup": "listbox",
        "aria-expanded": open,
        onClick: () => setOpen((prev) => !prev),
      },
      React.createElement(LockIcon, { size: 14 }),
      React.createElement("span", null, copy.triggerLabel),
      selected.length > 0
        ? React.createElement(
            "span",
            { className: "esp-picker-badge" },
            selected.length,
          )
        : null,
      React.createElement(
        "span",
        { className: "esp-picker-chevron" },
        React.createElement(ChevronDownIcon),
      ),
    ),
    selectedChipsBar && composerHost && ReactDOM?.createPortal
      ? ReactDOM.createPortal(selectedChipsBar, composerHost)
      : null,
    popoverNode && ReactDOM?.createPortal && typeof document !== "undefined"
      ? ReactDOM.createPortal(popoverNode, document.body)
      : popoverNode,
  );
}

function EncryptedSkillsPage() {
  const locale = (window.QwenPaw.host.useLocale?.() || "zh").toLowerCase();
  const zh = locale.startsWith("zh");
  const [suites, setSuites] = useState<SuiteCatalogItem[]>([]);
  const [categories, setCategories] = useState<string[]>([]);
  const [catalogVersion, setCatalogVersion] = useState("");
  const [activeCategory, setActiveCategory] =
    useState<string>(ALL_CATEGORY_KEY);
  const [selectedSuite, setSelectedSuite] = useState<SuiteCatalogItem | null>(
    null,
  );
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [reloadSeq, setReloadSeq] = useState(0);

  useEffect(() => {
    ensureStyles();
  }, []);

  useEffect(() => {
    if (!selectedSuite) return;
    const onKeyDown = (evt: KeyboardEvent) => {
      if (evt.key === "Escape") setSelectedSuite(null);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [selectedSuite]);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    async function loadCatalog() {
      setLoading(true);
      setError(null);
      try {
        const url = window.QwenPaw.host.getApiUrl(
          `frontend_plugin/${PLUGIN_ID}/files/assets/catalog.json`,
        );
        const resp = await fetch(url, { signal: controller.signal });
        if (!resp.ok) {
          throw new Error(`HTTP ${resp.status}`);
        }
        const data = (await resp.json()) as CatalogPayload;
        const normalized = normalizeCatalogPayload(data);
        if (active) {
          setSuites(normalized.suites);
          setCategories(normalized.categories);
          setCatalogVersion(normalized.version);
        }
      } catch (err) {
        if (!active || controller.signal.aborted) return;
        const msg = err instanceof Error ? err.message : String(err);
        setError(msg);
      } finally {
        if (active) setLoading(false);
      }
    }

    void loadCatalog();
    return () => {
      active = false;
      controller.abort();
    };
  }, [reloadSeq]);

  const categoryCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const suite of suites) {
      counts.set(suite.category, (counts.get(suite.category) || 0) + 1);
    }
    return counts;
  }, [suites]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return suites.filter((suite) => {
      if (
        activeCategory !== ALL_CATEGORY_KEY &&
        suite.category !== activeCategory
      ) {
        return false;
      }
      if (!q) return true;
      if (
        suite.name.toLowerCase().includes(q) ||
        suite.summary.toLowerCase().includes(q) ||
        suite.category.toLowerCase().includes(q) ||
        suite.tags.some((t) => t.toLowerCase().includes(q))
      ) {
        return true;
      }
      return suite.skills.some(
        (m) =>
          m.name.toLowerCase().includes(q) ||
          m.summary.toLowerCase().includes(q),
      );
    });
  }, [suites, activeCategory, query]);

  const copy = zh
    ? {
        title: "内置原生套件",
        allCategory: "全部",
        searchPlaceholder: "搜索套件名、用途或包含技能",
        clearSearch: "清空搜索",
        loading: "正在加载内置原生套件...",
        empty: "暂无内置原生套件",
        noMatch: "未找到匹配的原生套件",
        loadFailed: "原生套件列表加载失败",
        retry: "重试",
        skillCount: (n: number) => `${n} 个技能`,
        hasMcp: "含 MCP",
        viewDetail: "查看详情 ›",
        closeModal: "关闭",
        mcpSectionTitle: "已绑定 MCP 能力",
        skillsSectionTitle: (n: number) => `包含技能清单（${n}）`,
        versionLabel: (v: string) => `v${v}`,
      }
    : {
        title: "Built-in Native Suites",
        allCategory: "All",
        searchPlaceholder: "Search suite name, purpose, or skills",
        clearSearch: "Clear search",
        loading: "Loading built-in native suites...",
        empty: "No built-in native suites available",
        noMatch: "No matching native suites",
        loadFailed: "Failed to load native suites",
        retry: "Retry",
        skillCount: (n: number) => `${n} skill${n === 1 ? "" : "s"}`,
        hasMcp: "MCP",
        viewDetail: "Details ›",
        closeModal: "Close",
        mcpSectionTitle: "Bound MCP Capabilities",
        skillsSectionTitle: (n: number) => `Included Skills (${n})`,
        versionLabel: (v: string) => `v${v}`,
      };

  const modalNode = selectedSuite
    ? React.createElement(
        "div",
        {
          className: "esp-modal-backdrop",
          role: "dialog",
          "aria-modal": "true",
          "aria-label": selectedSuite.name,
          onClick: (evt: ReactNS.MouseEvent<HTMLDivElement>) => {
            if (evt.target === evt.currentTarget) {
              setSelectedSuite(null);
            }
          },
        },
        React.createElement(
          "div",
          { className: "esp-modal" },
          React.createElement(
            "div",
            { className: "esp-modal-head" },
            React.createElement(
              "div",
              { className: "esp-modal-title-wrap" },
              React.createElement(
                "div",
                { className: "esp-icon-tile" },
                React.createElement(LockIcon, { size: 20 }),
              ),
              React.createElement(
                "div",
                null,
                React.createElement(
                  "h2",
                  { className: "esp-modal-title" },
                  selectedSuite.name,
                ),
                React.createElement(
                  "div",
                  { className: "esp-meta-badges" },
                  React.createElement(
                    "span",
                    { className: "esp-tag esp-tag-accent" },
                    selectedSuite.category,
                  ),
                  React.createElement(
                    "span",
                    { className: "esp-tag" },
                    copy.skillCount(selectedSuite.skill_count),
                  ),
                  selectedSuite.has_mcp
                    ? React.createElement(
                        "span",
                        { className: "esp-tag esp-tag-accent" },
                        copy.hasMcp,
                      )
                    : null,
                  catalogVersion
                    ? React.createElement(
                        "span",
                        { className: "esp-tag" },
                        copy.versionLabel(catalogVersion),
                      )
                    : null,
                ),
              ),
            ),
            React.createElement(
              "button",
              {
                type: "button",
                className: "esp-modal-close",
                "aria-label": copy.closeModal,
                onClick: () => setSelectedSuite(null),
              },
              React.createElement(CloseIcon),
            ),
          ),
          React.createElement(
            "div",
            { className: "esp-modal-body" },
            React.createElement(
              "p",
              { className: "esp-modal-summary" },
              selectedSuite.summary,
            ),
            selectedSuite.tags.length > 0
              ? React.createElement(
                  "div",
                  { className: "esp-meta-badges" },
                  selectedSuite.tags.map((tag) =>
                    React.createElement(
                      "span",
                      { className: "esp-tag", key: tag },
                      `#${tag}`,
                    ),
                  ),
                )
              : null,
            selectedSuite.mcp_capabilities.length > 0
              ? React.createElement(
                  "div",
                  null,
                  React.createElement(
                    "h3",
                    { className: "esp-modal-section-title" },
                    copy.mcpSectionTitle,
                  ),
                  React.createElement(
                    "div",
                    { className: "esp-meta-badges" },
                    selectedSuite.mcp_capabilities.map((cap) =>
                      React.createElement(
                        "span",
                        { className: "esp-tag esp-tag-accent", key: cap },
                        cap,
                      ),
                    ),
                  ),
                )
              : null,
            React.createElement(
              "div",
              null,
              React.createElement(
                "h3",
                { className: "esp-modal-section-title" },
                copy.skillsSectionTitle(selectedSuite.skills.length),
              ),
              React.createElement(
                "ul",
                { className: "esp-skill-list" },
                selectedSuite.skills.map((member) =>
                  React.createElement(
                    "li",
                    { className: "esp-skill-row", key: member.name },
                    React.createElement(
                      "span",
                      { className: "esp-skill-row-name" },
                      member.name,
                    ),
                    member.summary
                      ? React.createElement(
                          "span",
                          { className: "esp-skill-row-desc" },
                          member.summary,
                        )
                      : null,
                  ),
                ),
              ),
            ),
          ),
        ),
      )
    : null;

  return React.createElement(
    "div",
    { className: "esp-page" },
    React.createElement(
      "header",
      { className: "esp-header" },
      React.createElement(
        "div",
        { className: "esp-title-row" },
        React.createElement("h1", { className: "esp-title" }, copy.title),
        !loading &&
          !error &&
          React.createElement("span", { className: "esp-count" }, filtered.length),
      ),
      React.createElement(
        "div",
        { className: "esp-search" },
        React.createElement(SearchIcon),
        React.createElement("input", {
          type: "text",
          className: "esp-search-input",
          value: query,
          placeholder: copy.searchPlaceholder,
          "aria-label": copy.searchPlaceholder,
          onChange: (event: ReactNS.ChangeEvent<HTMLInputElement>) =>
            setQuery(event.target.value),
        }),
        query
          ? React.createElement(
              "button",
              {
                type: "button",
                className: "esp-clear-btn",
                "aria-label": copy.clearSearch,
                onClick: () => setQuery(""),
              },
              React.createElement(CloseIcon),
            )
          : null,
      ),
    ),
    !loading && !error && categories.length > 0
      ? React.createElement(
          "div",
          { className: "esp-category-bar", role: "tablist" },
          React.createElement(
            "button",
            {
              type: "button",
              role: "tab",
              className: "esp-cat-pill",
              "data-active": activeCategory === ALL_CATEGORY_KEY ? "true" : "false",
              onClick: () => setActiveCategory(ALL_CATEGORY_KEY),
            },
            copy.allCategory,
            React.createElement("span", { className: "esp-cat-count" }, suites.length),
          ),
          categories.map((cat) =>
            React.createElement(
              "button",
              {
                key: cat,
                type: "button",
                role: "tab",
                className: "esp-cat-pill",
                "data-active": activeCategory === cat ? "true" : "false",
                onClick: () => setActiveCategory(cat),
              },
              cat,
              React.createElement(
                "span",
                { className: "esp-cat-count" },
                categoryCounts.get(cat) || 0,
              ),
            ),
          ),
        )
      : null,
    loading
      ? React.createElement("div", { className: "esp-state" }, copy.loading)
      : error
      ? React.createElement(
          "div",
          { className: "esp-state" },
          React.createElement("div", null, `${copy.loadFailed}: ${error}`),
          React.createElement(
            "button",
            {
              type: "button",
              className: "esp-retry-btn",
              onClick: () => setReloadSeq((n) => n + 1),
            },
            copy.retry,
          ),
        )
      : filtered.length === 0
      ? React.createElement(
          "div",
          { className: "esp-state" },
          suites.length === 0 ? copy.empty : copy.noMatch,
        )
      : React.createElement(
          "div",
          { className: "esp-grid" },
          filtered.map((suite) =>
            React.createElement(
              "article",
              {
                className: "esp-card",
                key: suite.id,
                tabIndex: 0,
                role: "button",
                onClick: () => setSelectedSuite(suite),
                onKeyDown: (evt: ReactNS.KeyboardEvent<HTMLElement>) => {
                  if (evt.key === "Enter" || evt.key === " ") {
                    evt.preventDefault();
                    setSelectedSuite(suite);
                  }
                },
              },
              React.createElement(
                "div",
                { className: "esp-card-head" },
                React.createElement(
                  "div",
                  { className: "esp-icon-tile" },
                  React.createElement(LockIcon, { size: 20 }),
                ),
                React.createElement(
                  "div",
                  { className: "esp-card-title-col" },
                  React.createElement(
                    "h2",
                    { className: "esp-name", title: suite.name },
                    suite.name,
                  ),
                  React.createElement(
                    "span",
                    { className: "esp-tag", style: { alignSelf: "flex-start" } },
                    suite.category,
                  ),
                ),
              ),
              React.createElement(
                "p",
                { className: "esp-summary", title: suite.summary },
                suite.summary,
              ),
              React.createElement(
                "div",
                { className: "esp-card-foot" },
                React.createElement(
                  "div",
                  { className: "esp-meta-badges" },
                  React.createElement(
                    "span",
                    { className: "esp-tag" },
                    copy.skillCount(suite.skill_count),
                  ),
                  suite.has_mcp
                    ? React.createElement(
                        "span",
                        { className: "esp-tag esp-tag-accent" },
                        copy.hasMcp,
                      )
                    : null,
                ),
                React.createElement(
                  "span",
                  { className: "esp-card-more" },
                  copy.viewDetail,
                ),
              ),
            ),
          ),
        ),
    modalNode,
  );
}

window.QwenPaw.route.add(PLUGIN_ID, {
  id: ROUTE_ID,
  path: ROUTE_PATH,
  component: EncryptedSkillsPage,
  meta: {
    domain: "workspace",
    title: (locale: string) =>
      locale.toLowerCase().startsWith("zh")
        ? "内置原生套件"
        : "Built-in Native Suites",
    scope: "agent",
    layout: "standard",
    navigation: "rail",
  },
});

window.QwenPaw.menu.add(PLUGIN_ID, {
  id: ROUTE_ID,
  location: "primary.agentScoped",
  parentId: "core.workspace-group",
  after: "core.skills",
  order: 12,
  label: () => (isZhLocale() ? "原生套件" : "Native Suites"),
  icon: SidebarLockIcon,
  route: ROUTE_ID,
});

if (window.QwenPaw.chat?.sender?.addPrefix) {
  window.QwenPaw.chat.sender.addPrefix(
    PLUGIN_ID,
    React.createElement(ChatSkillPicker),
    { id: "encrypted-skill-picker", order: 20 },
  );
}

if (window.QwenPaw.chat?.requestPayload?.add) {
  window.QwenPaw.chat.requestPayload.add(
    PLUGIN_ID,
    ({ payload }: { payload: Record<string, unknown> }) => {
      if (!secureSkillEnabledStore.isEnabled()) {
        return payload;
      }
      const picked = selectedSuitesStore.getSelected();
      if (picked.length === 0 || !Array.isArray(payload.input)) {
        return payload;
      }
      const nextInput = [...payload.input] as Array<Record<string, unknown>>;
      for (let i = nextInput.length - 1; i >= 0; i -= 1) {
        const entry = nextInput[i];
        if (!entry || entry.role !== "user") continue;
        const existingMeta =
          entry.metadata && typeof entry.metadata === "object"
            ? (entry.metadata as Record<string, unknown>)
            : {};
        nextInput[i] = {
          ...entry,
          metadata: {
            ...existingMeta,
            [SELECTED_SUITES_META_KEY]: picked.map((s) => ({
              id: s.id,
              name: s.name,
            })),
          },
        };
        selectedSuitesStore.clear();
        return { ...payload, input: nextInput };
      }
      return payload;
    },
    { id: "encrypted-skill-payload", order: 20 },
  );
}

if (window.QwenPaw.chat?.request?.prepend) {
  window.QwenPaw.chat.request.prepend(
    PLUGIN_ID,
    ({ data }: { data: Record<string, unknown> }) => {
      const meta =
        data?.metadata && typeof data.metadata === "object"
          ? (data.metadata as Record<string, unknown>)
          : null;
      const rawSuites = meta?.[SELECTED_SUITES_META_KEY];
      const labels: string[] = [];
      if (Array.isArray(rawSuites) && rawSuites.length > 0) {
        for (const item of rawSuites) {
          if (typeof item === "string" && item.trim()) {
            labels.push(item.trim());
          } else if (item && typeof item === "object") {
            const obj = item as Record<string, unknown>;
            const label =
              (typeof obj.name === "string" && obj.name.trim()) ||
              (typeof obj.id === "string" && obj.id.trim()) ||
              "";
            if (label) labels.push(label);
          }
        }
      } else {
        const rawSkills = meta?.[SELECTED_SKILLS_META_KEY];
        if (Array.isArray(rawSkills)) {
          for (const v of rawSkills) {
            if (typeof v === "string" && v.trim()) {
              labels.push(v.trim());
            }
          }
        }
      }
      if (labels.length === 0) return null;
      ensureStyles();
      return React.createElement(
        "div",
        { className: "esp-msg-chips" },
        labels.map((label, idx) =>
          React.createElement(
            "span",
            { className: "esp-msg-chip", key: `${label}-${idx}`, title: label },
            React.createElement(LockIcon, { size: 11 }),
            React.createElement("span", null, label),
          ),
        ),
      );
    },
    { id: "encrypted-skill-request-chips", order: 10 },
  );
}
