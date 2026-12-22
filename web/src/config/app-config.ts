import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "APEX Shield Break",
  version: packageJson.version,
  build: "rs-build 20261221",
  copyright: `© ${currentYear}, Shield Break.`,
  meta: {
    title: "APEX Shield Break — Autonomous Penetration Testing Console",
    description: "Console for the LLM-driven autonomous penetration testing system",
  },
};
