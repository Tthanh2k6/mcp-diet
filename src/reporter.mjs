/**
 * Formats an analyzed audit report as human-readable ASCII tables & sections or JSON.
 */
export function formatTextReport(analysis) {
  const lines = [];
  const { thresholds, skills, mcps, rules, securityFlags, warnings, recommendations, summary } = analysis;

  lines.push(`=== 1. ACTIVE SKILLS (Target <= ${thresholds.skillsMax} per agent) ===`);
  for (const group of skills.providers) {
    if (!group.exists) {
      lines.push(`  ${group.provider.padEnd(11)}: MISSING (${group.path})`);
      continue;
    }
    const countStr = String(group.activeCount).padStart(3);
    const tokStr = `~${group.estimatedFrontmatterTokens} frontmatter tokens`.padEnd(26);
    lines.push(`  ${group.provider.padEnd(11)}: ${countStr} skills  (${tokStr}) [${group.status}]`);
    if (group.executableScripts && group.executableScripts.length > 0) {
      const sample = group.executableScripts
        .slice(0, 5)
        .map((s) => `${s.skill}/${s.name}`)
        .join(', ');
      lines.push(
        `    [SEC NOTE] ${group.executableScripts.length} executable script(s) inside ${group.provider} skills: [${sample}]`
      );
    }
    if (group.suspiciousPatterns && group.suspiciousPatterns.length > 0) {
      const sample = group.suspiciousPatterns
        .slice(0, 5)
        .map((p) => `${p.skill}:${p.rule}`)
        .join(', ');
      lines.push(
        `    [SEC WARN] ${group.suspiciousPatterns.length} suspicious instruction pattern(s) (OWASP MCP03): [${sample}]`
      );
    }
    if (group.deadSkillRefs && group.deadSkillRefs.length > 0) {
      const sample = group.deadSkillRefs
        .slice(0, 5)
        .map((r) => r.ref)
        .join(', ');
      lines.push(
        `    [DEAD REF] ${group.deadSkillRefs.length} missing SKILL.md router path(s): [${sample}]`
      );
    }
  }

  lines.push('');
  lines.push('=== 2. MCP SERVERS & CATEGORY OVERLAPS ===');
  for (const client of mcps.clients) {
    if (!client.exists) {
      lines.push(`  ${client.client.padEnd(11)}: MISSING (${client.path})`);
      continue;
    }
    if (client.parseError) {
      lines.push(`  ${client.client.padEnd(11)}: PARSE ERROR (${client.parseError})`);
      continue;
    }
    const activeList = client.enabledServers.length > 0 ? client.enabledServers.join(', ') : 'none';
    const disabledPart =
      client.disabledServers.length > 0 ? ` | disabled=[${client.disabledServers.join(', ')}]` : '';
    lines.push(`  ${client.client.padEnd(11)}: active=[${activeList}]${disabledPart}`);

    for (const overlap of client.overlaps || []) {
      lines.push(
        `    [WARN] Duplicate ${overlap.category} MCPs enabled: [${overlap.servers.join(', ')}] (~${overlap.combinedTokens} tokens)`
      );
    }
  }
  lines.push(
    `  MCP Footprint: ~${mcps.totalEstimatedMcpTokens} est. active schema tokens (${mcps.totalEnabledMcps} enabled, ${mcps.totalDisabledMcps} disabled saving ~${mcps.savedDisabledMcpTokens} tokens)`
  );

  lines.push('');
  lines.push(`=== 3. ALWAYS-LOADED RULES FILES (Target <= ${thresholds.rulesMaxKb} KB per file) ===`);
  if (rules.files.length === 0) {
    lines.push('  No always-loaded rule files discovered.');
  } else {
    for (const rf of rules.files) {
      const kbStr = `${rf.kb.toFixed(1)} KB`.padStart(8);
      const statusStr = `[${rf.status.padEnd(12)}]`;
      lines.push(`  ${kbStr}  ${statusStr}  ${rf.path} (~${rf.estimatedTokens} tokens)`);
    }
    lines.push(
      `  TOTAL RULES: ${rules.totalRulesKb.toFixed(1)} KB (~${rules.totalRulesTokens} est. tokens if all loaded)`
    );
  }

  lines.push('');
  lines.push('=== SUMMARY ===');
  lines.push(
    `  Estimated session-start context footprint: ~${summary.totalEstimatedStartupTokens} tokens`
  );
  if (securityFlags.length > 0) {
    lines.push(`  Trust-boundary script notes: ${securityFlags.length} provider(s) with executable scripts in skills`);
  }

  if (warnings.length > 0) {
    for (const w of warnings) {
      lines.push(`  [!] ${w.message}`);
    }
  } else {
    lines.push('  [OK] Zero context bloat or duplicate MCP category warnings.');
  }

  if (recommendations.length > 0) {
    for (const rec of recommendations) {
      lines.push(`  [TIP] ${rec}`);
    }
  }

  return lines.join('\n');
}

export function formatJsonReport(analysis) {
  return JSON.stringify(analysis, null, 2);
}
