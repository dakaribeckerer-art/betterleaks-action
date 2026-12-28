#!/usr/bin/env node
import { Command } from "commander";

export function buildCli(): Command {
  const program = new Command();
  program
    .name("betterleaks-action")
    .description("Drop-in Node 24 GitHub Action for Betterleaks v1.9.0 with SARIF, PR comments, and .gitleaks.toml compatibility")
    .version("0.1.0");
  return program;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  buildCli().parse(process.argv);
}
