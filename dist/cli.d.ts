#!/usr/bin/env node
import { Command } from 'commander';

declare function buildCli(): Command;

export { buildCli };
