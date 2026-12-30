import React, { useState } from 'react';
import { SafeAreaView, ScrollView, StyleSheet, Switch, Text, TouchableOpacity, View } from 'react-native';
import { classifyCacheStaleness } from './lib/securityAndCache';

type Tab = 'posture' | 'fix-first' | 'approvals' | 'agents' | 'sessions' | 'alerts';

export default function App() {
  const [tab, setTab] = useState<Tab>('posture');
  const [prefs, setPrefs] = useState({
    newKevMatches: true,
    slaBreaches: true,
    offlineAgents: true,
  });

  const staleness = classifyCacheStaleness(new Date().toISOString());

  return (
    <SafeAreaView style={styles.root}>
      <View style={styles.header}>
        <Text style={styles.title}>Kavach Security</Text>
        <Text style={styles.badge}>{staleness.label}</Text>
      </View>

      <ScrollView horizontal showsHorizontalScrollIndicator={false} style={styles.tabBar}>
        {(['posture', 'fix-first', 'approvals', 'agents', 'sessions', 'alerts'] as const).map(
          (id) => (
            <TouchableOpacity
              key={id}
              onPress={() => setTab(id)}
              style={[styles.tab, tab === id && styles.tabActive]}
            >
              <Text style={[styles.tabText, tab === id && styles.tabTextActive]}>{id}</Text>
            </TouchableOpacity>
          ),
        )}
      </ScrollView>

      <ScrollView contentContainerStyle={styles.body}>
        {tab === 'posture' && (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Posture Summary &amp; Rating</Text>
            <Text style={styles.muted}>
              Connect your workspace via SSO / Passkey + Biometric Unlock to load live posture
              scores, rating grades, and KEV trends.
            </Text>
          </View>
        )}
        {tab === 'fix-first' && (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Fix First &amp; Finding Details</Text>
            <Text style={styles.muted}>
              Shows top prioritized patch actions ranked by risk reduction per effort with plain-
              English exploit/context reasons.
            </Text>
          </View>
        )}
        {tab === 'approvals' && (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Pending Approvals</Text>
            <Text style={styles.muted}>
              Review and approve exception requests and maintenance-window patch executions.
            </Text>
          </View>
        )}
        {tab === 'agents' && (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Agent Status &amp; Scan Now</Text>
            <Text style={styles.muted}>
              Monitor online/offline endpoint agents and trigger read-only on-demand scans.
            </Text>
          </View>
        )}
        {tab === 'sessions' && (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Device Sessions &amp; Remote Revoke</Text>
            <Text style={styles.muted}>
              Rotating refresh tokens stored in OS Keychain / Keystore. Revoke lost devices
              instantly.
            </Text>
          </View>
        )}
        {tab === 'alerts' && (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Push Notification Preferences</Text>
            <View style={styles.row}>
              <Text>New KEV matches</Text>
              <Switch
                value={prefs.newKevMatches}
                onValueChange={(v) => setPrefs((p) => ({ ...p, newKevMatches: v }))}
              />
            </View>
            <View style={styles.row}>
              <Text>SLA breaches</Text>
              <Switch
                value={prefs.slaBreaches}
                onValueChange={(v) => setPrefs((p) => ({ ...p, slaBreaches: v }))}
              />
            </View>
            <View style={styles.row}>
              <Text>Offline agents</Text>
              <Switch
                value={prefs.offlineAgents}
                onValueChange={(v) => setPrefs((p) => ({ ...p, offlineAgents: v }))}
              />
            </View>
          </View>
        )}
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#f8fafc' },
  header: {
    padding: 16,
    backgroundColor: '#0f172a',
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  title: { color: '#ffffff', fontSize: 18, fontWeight: '700' },
  badge: { color: '#cbd5e1', fontSize: 11, fontFamily: 'monospace' },
  tabBar: { flexGrow: 0, backgroundColor: '#ffffff', borderBottomWidth: 1, borderColor: '#e2e8f0' },
  tab: { paddingHorizontal: 14, paddingVertical: 12 },
  tabActive: { borderBottomWidth: 2, borderColor: '#0f172a' },
  tabText: { color: '#64748b', fontSize: 12, textTransform: 'capitalize' },
  tabTextActive: { color: '#0f172a', fontWeight: '600' },
  body: { padding: 16, gap: 12 },
  card: {
    backgroundColor: '#ffffff',
    borderRadius: 10,
    padding: 16,
    borderWidth: 1,
    borderColor: '#e2e8f0',
    gap: 10,
  },
  cardTitle: { fontSize: 15, fontWeight: '600', color: '#0f172a' },
  muted: { fontSize: 13, color: '#475569', lineHeight: 19 },
  row: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' },
});
