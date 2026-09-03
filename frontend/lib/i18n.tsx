"use client"

// EMBRA arayüz sözlüğü + kullanıcı tercihleri (dil, yenileme aralığı,
// anomali filtreleri). Tercihler localStorage'da kalıcıdır.
//
// Kernel event mesajları yapısal alanlardan bu sözlükle kurulur. Hardening
// önerileri ve yapısal sözleşmesi olmayan backend metinleri ham gösterilir.
// Yeni dil eklemek = Lang'e ekle + her girdiye alan.
//
// Büyük harf tuzağı: CSS `uppercase` lang="tr" altında İngilizce kelimeleri
// Türkçe kurala göre büyütür (critical → CRİTİCAL). Rozet metinleri bu
// yüzden sözlükte hazır BÜYÜK yazılır, CSS'e bırakılmaz.

import { createContext, useContext, useEffect, useMemo, useState } from "react"
import type { Severity } from "@/lib/api"

export type Lang = "tr" | "en"

const dict = {
  /* --- Navigasyon / sayfa başlıkları --- */
  "nav.dashboard": { tr: "Genel Bakış", en: "Overview" },
  "nav.alerts": { tr: "Anomaliler", en: "Anomalies" },
  "nav.baseline": { tr: "Davranış Profilleri", en: "Behavior Profiles" },
  "nav.novelty": { tr: "Kimlik & Yenilik", en: "Identity & Novelty" },
  "nav.tree": { tr: "Süreç Ağacı", en: "Process Tree" },
  "nav.network": { tr: "Ağ & Tehdit", en: "Network & Threat" },
  "nav.intel": { tr: "Tehdit İstihbaratı", en: "Threat Intel" },
  "nav.hardening": { tr: "Sıkılaştırma", en: "Hardening" },
  "nav.settings": { tr: "Ayarlar", en: "Settings" },

  /* --- Ortak --- */
  "common.loading": { tr: "Yükleniyor…", en: "Loading…" },
  "common.process": { tr: "Süreç", en: "Process" },
  "common.user": { tr: "Kullanıcı", en: "User" },
  "common.status": { tr: "Durum", en: "Status" },
  "common.time": { tr: "Zaman", en: "Time" },
  "common.records": { tr: "kayıt", en: "records" },
  "common.cancel": { tr: "Vazgeç", en: "Cancel" },
  "common.close": { tr: "Kapat", en: "Close" },
  "common.confirmTitle": { tr: "Onay gerekli", en: "Confirmation required" },

  /* --- Alarm detay modal'ı --- */
  "adet.title": { tr: "Alarm Detayı", en: "Alert Detail" },
  "adet.mitreHint": { tr: "MITRE ATT&CK tekniğini aç", en: "Open MITRE ATT&CK technique" },
  "adet.syscalls": { tr: "Tetikleyen syscall'lar", en: "Triggering syscalls" },
  "adet.fields": { tr: "Detaylar", en: "Details" },
  "adet.chain": { tr: "Süreç zinciri", en: "Process chain" },
  "adet.ruleId": { tr: "Kural kimliği", en: "Rule ID" },
  "adet.sigmaLevel": { tr: "Sigma seviyesi", en: "Sigma level" },
  "adet.matchedType": { tr: "Tetikleyen event", en: "Matched event" },
  "adet.domain": { tr: "Domain", en: "Domain" },
  "adet.resolvedIps": { tr: "Çözümlenen IP'ler", en: "Resolved IPs" },
  "adet.threatNote": { tr: "Tehdit notu", en: "Threat note" },
  "adet.threatStatus": { tr: "Tehdit durumu", en: "Threat status" },
  "adet.ended": {
    tr: "Süreç sonlanmış — canlı süreç bilgisi yok.",
    en: "Process has ended — no live process info.",
  },

  /* --- Severity rozetleri (hazır büyük harf) --- */
  "sev.critical": { tr: "KRİTİK", en: "CRITICAL" },
  "sev.high": { tr: "YÜKSEK", en: "HIGH" },
  "sev.medium": { tr: "ORTA", en: "MEDIUM" },
  "sev.low": { tr: "DÜŞÜK", en: "LOW" },

  /* --- Aksiyonlar --- */
  "act.kill": { tr: "SONLANDIR", en: "KILL" },
  "act.suspend": { tr: "ASKIYA AL", en: "SUSPEND" },
  "act.suspended": { tr: "ASKIDA", en: "SUSPENDED" },
  "act.ended": { tr: "SONLANDI", en: "ENDED" },

  /* --- Üst çubuk --- */
  "topbar.backendDown": { tr: "Backend'e ulaşılamıyor", en: "Backend unreachable" },
  "topbar.tokenPlaceholder": { tr: "Aksiyon token'ı", en: "Action token" },
  "topbar.tokenTitle": {
    tr: "Aksiyon (sonlandır/askıya al) token'ı — sunucu açılışında EMBRA_TOKEN olarak loglanır",
    en: "Action (kill/suspend) token — logged as EMBRA_TOKEN at server startup",
  },

  /* --- Anomaliler paneli --- */
  "alerts.title": { tr: "Anomali Tespiti", en: "Anomaly Detection" },
  "alerts.clear": { tr: "Temizle", en: "Clear" },
  "alerts.clearTitle": { tr: "Geçmiş anomalileri sil (timeline'dan)", en: "Delete past anomalies (from timeline)" },
  "alerts.clearConfirm": {
    tr: "Geçmiş anomaliler (alarm + yüksek/kritik olaylar) timeline'dan kalıcı silinir. Canlı tespit etkilenmez; yeni olaylar yeniden birikir. Devam edilsin mi?",
    en: "Past anomalies (alerts + high/critical events) will be permanently deleted from the timeline. Live detection is unaffected; new events will accumulate again. Continue?",
  },
  "alerts.severity": { tr: "Önem", en: "Severity" },
  "alerts.reason": { tr: "Sebep", en: "Reason" },
  "alerts.action": { tr: "Aksiyon", en: "Action" },
  "alerts.empty": { tr: "Anomali tespit edilmedi.", en: "No anomalies detected." },
  "alerts.emptySearch": { tr: "Aramayla eşleşen anomali yok.", en: "No anomalies match the search." },
  "alerts.sortHint": { tr: "Sırala (azalan → artan → varsayılan)", en: "Sort (desc → asc → default)" },
  "alerts.approve": { tr: "Profile ekle", en: "Add to profile" },
  "alerts.approveTitle": {
    tr: "Bu syscall'ları sürecin davranış profiline ekle — aynı sapma bir daha alarm üretmez (token gerekir)",
    en: "Add these syscalls to the process's behavior profile — the same deviation will no longer alert (requires token)",
  },
  "alerts.approved": { tr: "✓ Profile eklendi", en: "✓ Added to profile" },

  /* --- Alarm kaynak etiketleri (hazır büyük harf — İ tuzağı) --- */
  "src.sigma": { tr: "SIGMA", en: "SIGMA" },
  "src.lolbin": { tr: "LOLBIN", en: "LOLBIN" },
  "src.profile": { tr: "KURAL", en: "RULE" },
  "src.baseline": { tr: "PROFİL", en: "PROFILE" },
  "src.correlation": { tr: "KORELASYON", en: "CORRELATION" },

  /* --- Davranış profilleri paneli --- */
  "base.title": { tr: "Davranış Profilleri", en: "Behavior Profiles" },
  "base.learning": { tr: "ÖĞRENİYOR", en: "LEARNING" },
  "base.ready": { tr: "HAZIR", en: "READY" },
  "base.disabled": { tr: "KAPALI", en: "DISABLED" },
  "base.disabledDesc": {
    tr: "Davranış profili motoru kapalı — öğrenme ve sapma tespiti durdu. Ayarlar'dan tekrar açabilirsiniz; Sigma ve statik kurallar çalışmaya devam eder.",
    en: "The behavior profile engine is off — learning and deviation detection are stopped. Re-enable it in Settings; Sigma and static rules keep running.",
  },
  "base.learningDesc": {
    tr: "EMBRA ilk {min} dakika boyunca her sürecin kullandığı syscall'ları toplar ve 'normal' davranış profilini çıkarır. Süre dolunca profiller dondurulur, diske yazılır (baseline.json) ve sapma tespiti başlar. Bu aşamada profil alarmı üretilmez.",
    en: "For the first {min} minutes EMBRA collects each process's syscalls to build its 'normal' behavior profile. When the window closes, profiles are frozen, written to disk (baseline.json) and deviation detection starts. No profile alerts are produced during this phase.",
  },
  "base.readyDesc": {
    tr: "Profiller donduruldu. Öğrenilmiş bir süreç profili dışında YENİ bir syscall yaparsa orta önemli 'profil dışı syscall' alarmı üretilir; öğrenme sırasında hiç görülmeyen süreçler alarm üretmez. Meşru bir alarm için Anomaliler'deki 'Profile ekle' ile syscall'ı profile işleyin — kalıcıdır, restart'ta korunur.",
    en: "Profiles are frozen. If a learned process performs a NEW syscall outside its profile, a medium 'profile deviation' alert is raised; processes never seen during learning don't alert. For a legitimate alert, use 'Add to profile' in Anomalies to record the syscall — it persists across restarts.",
  },
  "base.remaining": { tr: "{min} dk kaldı", en: "{min} min left" },
  "base.procs": { tr: "süreç profili", en: "process profiles" },
  "base.search": { tr: "Süreç ara…", en: "Search processes…" },
  "base.syscallCount": { tr: "syscall", en: "syscalls" },
  "base.approvedTag": { tr: "onaylı", en: "approved" },
  "base.unapprove": { tr: "Onayı kaldır (yeniden sapma sayılır)", en: "Remove approval (flagged again)" },
  "base.empty": {
    tr: "Henüz profil yok — öğrenme yeni başlamış olabilir.",
    en: "No profiles yet — learning may have just started.",
  },
  "base.noMatch": { tr: "Aramayla eşleşen profil yok.", en: "No matching profiles." },
  "base.err": {
    tr: "Profil durumu alınamadı — backend erişilebilir mi?",
    en: "Could not fetch profile status — is the backend reachable?",
  },
  "base.rowTitle": { tr: "Syscall listesini aç/kapat", en: "Toggle syscall list" },
  "base.persisted": {
    tr: "diske kayıtlı — restart öğrenmeyi sıfırlamaz",
    en: "persisted to disk — restarts don't reset learning",
  },
  "base.export": { tr: "Dışa aktar", en: "Export" },
  "base.exportTitle": {
    tr: "Mevcut profilleri baseline.json olarak indir (yedek / başka makineye taşıma)",
    en: "Download current profiles as baseline.json (backup / move to another machine)",
  },
  "base.import": { tr: "İçe aktar", en: "Import" },
  "base.relearn": { tr: "Yeniden öğren", en: "Relearn" },
  "base.relearnTitle": {
    tr: "Tüm profilleri sil ve öğrenmeyi baştan başlat (onaylar korunur)",
    en: "Delete all profiles and restart learning (approvals are kept)",
  },
  "base.relearnConfirm": {
    tr: "Tüm öğrenilmiş profiller silinecek ve öğrenme penceresi baştan işleyecek. Onaylı syscall'lar korunur. Devam edilsin mi?",
    en: "All learned profiles will be deleted and the learning window restarts. Approved syscalls are kept. Continue?",
  },
  "base.importTitle": {
    tr: "Dışa aktarılmış bir baseline.json yükle (token gerekir)",
    en: "Load an exported baseline.json (requires token)",
  },
  "base.importReplace": { tr: "Değiştir", en: "Replace" },
  "base.importReplaceDesc": {
    tr: "mevcut profiller silinir, dosyadakiler yüklenir",
    en: "current profiles are wiped and replaced by the file",
  },
  "base.importAdd": { tr: "Yalnız yeni", en: "Only new" },
  "base.importAddDesc": {
    tr: "yalnız olmayan profiller eklenir, var olanlara dokunulmaz",
    en: "only missing profiles are added; existing ones are untouched",
  },

  /* --- Executable kimliği + davranış yeniliği --- */
  "novelty.title": { tr: "Kimlik & Davranış Yeniliği", en: "Identity & Behavior Novelty" },
  "novelty.shadowDesc": {
    tr: "Gölge mod: EMBRA executable kimliğine göre davranışın yeni, öğreniliyor veya normal olduğunu hesaplar ve olası yeni önemi gösterir; gerçek alarm önemini henüz değiştirmez.",
    en: "Shadow mode: EMBRA evaluates whether behavior is novel, learning or normal per executable identity and shows the prospective severity; it does not change actual alert severity yet.",
  },
  "novelty.state.normal": { tr: "NORMAL", en: "NORMAL" },
  "novelty.state.novel": { tr: "YENİ", en: "NOVEL" },
  "novelty.state.learning": { tr: "ÖĞRENİYOR", en: "LEARNING" },
  "novelty.state.unknown": { tr: "BİLİNMİYOR", en: "UNKNOWN" },
  "novelty.state.disabled": { tr: "KAPALI", en: "DISABLED" },
  "novelty.state.error": { tr: "HATA", en: "ERROR" },
  "novelty.badgeShadow": {
    tr: "Gölge önem: {severity} (canlı önem değişmedi)",
    en: "Shadow severity: {severity} (live severity unchanged)",
  },
  "novelty.fingerprints": { tr: "executable kimliği", en: "executable identities" },
  "novelty.behaviors": { tr: "davranış", en: "behaviors" },
  "novelty.pending": { tr: "bekleyen aday", en: "pending candidates" },
  "novelty.novelCount": { tr: "yeni davranış", en: "novel behaviors" },
  "novelty.learningCount": { tr: "öğreniliyor", en: "learning" },
  "novelty.evictions": { tr: "LRU çıkarımı", en: "LRU evictions" },
  "novelty.search": {
    tr: "Kimlik, event sınıfı, niteleyici veya durum ara…",
    en: "Search identity, event class, qualifier or state…",
  },
  "novelty.state": { tr: "Durum", en: "State" },
  "novelty.fingerprint": { tr: "Kimlik (fp)", en: "Identity (fp)" },
  "novelty.class": { tr: "Event sınıfı", en: "Event class" },
  "novelty.qualifier": { tr: "Niteleyici", en: "Qualifier" },
  "novelty.observations": { tr: "Gözlem", en: "Observations" },
  "novelty.generations": { tr: "Nesil", en: "Generations" },
  "novelty.lastSeen": { tr: "Son görülme", en: "Last seen" },
  "novelty.actions": { tr: "Onay", en: "Approval" },
  "novelty.approveExact": { tr: "Bu davranış", en: "This behavior" },
  "novelty.approveExactTitle": {
    tr: "Yalnız bu fp + event sınıfı + niteleyici üçlüsünü normal kabul et (token gerekir)",
    en: "Approve only this fp + event class + qualifier tuple as normal (requires token)",
  },
  "novelty.approveClass": { tr: "Tüm sınıf", en: "Whole class" },
  "novelty.approveClassTitle": {
    tr: "Bu executable kimliği için event sınıfının tüm niteleyicilerini normal kabul et — geniş onaydır (token gerekir)",
    en: "Approve every qualifier in this event class for this executable identity — broad approval (requires token)",
  },
  "novelty.approved": { tr: "onaylı", en: "approved" },
  "novelty.classApproved": { tr: "sınıf onaylı", en: "class approved" },
  "novelty.reset": { tr: "Kayıtları sıfırla", en: "Reset records" },
  "novelty.resetTitle": {
    tr: "Tüm executable kimliği, öğrenme ve onay kayıtlarını sil (token gerekir)",
    en: "Delete all executable identity, learning and approval records (requires token)",
  },
  "novelty.resetConfirm": {
    tr: "Tüm kimlik ilk-görülme zamanları, öğrenilmiş davranışlar ve kullanıcı onayları kalıcı olarak silinecek. Öğrenme baştan başlayacak. Devam edilsin mi?",
    en: "All identity first-seen timestamps, learned behaviors and user approvals will be permanently deleted. Learning will restart. Continue?",
  },
  "novelty.fetchError": {
    tr: "Novelty durumu alınamadı — backend erişilebilir mi?",
    en: "Could not fetch novelty state — is the backend reachable?",
  },
  "novelty.storeError": {
    tr: "Novelty store hata durumunda; onaylar kapalı. Kontrollü sıfırlama gerekir.",
    en: "Novelty store is in an error state; approvals are disabled. A controlled reset is required.",
  },
  "novelty.empty": {
    tr: "Henüz puanlanabilir davranış görülmedi. Executable kimlikleri oluşsa bile tablo yalnız güvenlik davranışı gözlemlendiğinde dolar.",
    en: "No scoreable behavior has been observed yet. Identities may exist, but this table fills only after a security behavior is observed.",
  },
  "novelty.noMatch": { tr: "Aramayla eşleşen davranış yok.", en: "No behavior matches the search." },

  /* --- Kernel event akışı --- */
  "feed.title": { tr: "Kernel Event Akışı", en: "Kernel Event Feed" },
  "feed.all": { tr: "Tümü", en: "All" },
  "feed.important": { tr: "Önemli", en: "Important" },
  "feed.alerts": { tr: "Alarm", en: "Alerts" },
  "feed.paused": { tr: "DURDU", en: "PAUSED" },
  "feed.pauseTitle": { tr: "Akışı duraklat (analiz için)", en: "Pause the feed (for analysis)" },
  "feed.resumeTitle": { tr: "Akışı sürdür", en: "Resume the feed" },
  "feed.empty": {
    tr: "Henüz event yok — sistem aktivitesi burada akar.",
    en: "No events yet — system activity streams here.",
  },
  "feed.last": { tr: "son", en: "last" },
  "feed.openDetail": { tr: "Süreç detayını aç", en: "Open process detail" },

  /* --- Kernel event tipleri ve mesajları (rozetler hazır büyük harf) --- */
  "evt.process_exec.label": { tr: "EXEC", en: "EXEC" },
  "evt.process_exec.desc": { tr: "Yeni program çalıştırıldı", en: "New program executed" },
  "evt.process_exit.label": { tr: "EXIT", en: "EXIT" },
  "evt.process_exit.desc": { tr: "Süreç sonlandı", en: "Process exited" },
  "evt.net_connect.label": { tr: "AĞ", en: "NET" },
  "evt.net_connect.desc": { tr: "Dışa bağlantı denemesi", en: "Outbound connection attempt" },
  "evt.file_open.label": { tr: "DOSYA", en: "FILE" },
  "evt.file_open.desc": { tr: "Hassas dosyaya erişim", en: "Sensitive file access" },
  "evt.ptrace.label": { tr: "PTRACE", en: "PTRACE" },
  "evt.ptrace.desc": { tr: "Başka sürece müdahale (debug/injection)", en: "Process access (debug/injection)" },
  "evt.setid.label": { tr: "YETKİ", en: "IDENTITY" },
  "evt.setid.desc": { tr: "Kullanıcı kimliği değişimi", en: "User identity change" },
  "evt.kmod.label": { tr: "KMOD", en: "KMOD" },
  "evt.kmod.desc": { tr: "Kernel modülü işlemi", en: "Kernel module operation" },
  "evt.memfd.label": { tr: "MEMFD", en: "MEMFD" },
  "evt.memfd.desc": { tr: "Bellek-içi dosya oluşturma", en: "In-memory file creation" },
  "evt.bpf.label": { tr: "BPF", en: "BPF" },
  "evt.bpf.desc": { tr: "eBPF programı yükleme", en: "eBPF program load" },
  "evt.setgid.label": { tr: "GRUP", en: "GROUP" },
  "evt.setgid.desc": { tr: "Grup kimliği değişimi", en: "Group identity change" },
  "evt.mount.label": { tr: "MOUNT", en: "MOUNT" },
  "evt.mount.desc": { tr: "Dosya sistemi bağlama/çözme", en: "Filesystem mount/unmount" },
  "evt.namespace.label": { tr: "NS", en: "NS" },
  "evt.namespace.desc": { tr: "Namespace değişimi", en: "Namespace change" },
  "evt.rawsock.label": { tr: "HAM SOKET", en: "RAW SOCKET" },
  "evt.rawsock.desc": { tr: "Ham veya paket soketi açma", en: "Raw or packet socket creation" },
  "evt.unlink.label": { tr: "SİLME", en: "DELETE" },
  "evt.unlink.desc": { tr: "İzlenen yolda silme/yeniden adlandırma", en: "Delete/rename in watched path" },
  "evt.mass_delete.label": { tr: "TOPLU SİLME", en: "MASS DELETE" },
  "evt.mass_delete.desc": { tr: "Yüksek hacimli dosya silme/yeniden adlandırma", en: "High-volume file deletion/rename" },
  "evt.dns_query.label": { tr: "DNS", en: "DNS" },
  "evt.dns_query.desc": { tr: "Domain için DNS sorgusu", en: "DNS query for a domain" },
  "evt.alert.label": { tr: "ALARM", en: "ALERT" },
  "evt.alert.desc": { tr: "Kural motoru alarmı", en: "Rule engine alert" },

  "evt.process_exit.message": { tr: "{comm} sonlandı", en: "{comm} exited" },
  "evt.process_exit.code": { tr: " (kod {code})", en: " (code {code})" },
  "evt.process_exit.signal": { tr: " (sinyal {signal})", en: " (signal {signal})" },
  "evt.file_open.message": { tr: "{path} — {access} erişimi", en: "{path} — {access} access" },
  "evt.file_open.access.read": { tr: "okuma", en: "read" },
  "evt.file_open.access.write": { tr: "yazma", en: "write" },
  "evt.file_open.access.read-write": { tr: "okuma-yazma", en: "read-write" },
  "evt.ptrace.message": { tr: "ptrace {request} → PID {pid}", en: "ptrace {request} → PID {pid}" },
  "evt.setid.message": { tr: "UID değişimi: {from} → {to} ({variant})", en: "UID change: {from} → {to} ({variant})" },
  "evt.setgid.message": { tr: "GID değişimi: {to} ({variant})", en: "GID change: {to} ({variant})" },
  "evt.kmod.loaded": { tr: "Kernel modülü yüklendi ({variant})", en: "Kernel module loaded ({variant})" },
  "evt.kmod.removed": { tr: "Kernel modülü kaldırıldı ({variant})", en: "Kernel module removed ({variant})" },
  "evt.bpf.message": { tr: "eBPF programı yüklendi ({cmd})", en: "eBPF program loaded ({cmd})" },
  "evt.memfd.message": { tr: "Bellek-içi dosya oluşturuldu: {name}", en: "In-memory file created: {name}" },
  "evt.mount.mounted": { tr: "Dosya sistemi bağlandı: {target}", en: "Filesystem mounted: {target}" },
  "evt.mount.unmounted": { tr: "Dosya sistemi çözüldü: {target}", en: "Filesystem unmounted: {target}" },
  "evt.namespace.message": { tr: "Namespace değişimi ({op}): {namespaces}", en: "Namespace change ({op}): {namespaces}" },
  "evt.rawsock.sock_raw": { tr: "Ham IP soketi açıldı (SOCK_RAW)", en: "Raw IP socket opened (SOCK_RAW)" },
  "evt.rawsock.af_packet": { tr: "Ham paket soketi açıldı (AF_PACKET) — paket yakalama yeteneği", en: "Raw packet socket opened (AF_PACKET) — packet capture capability" },
  "evt.unlink.deleted": { tr: "İzlenen yolda dosya silindi: {path}", en: "File deleted in watched path: {path}" },
  "evt.unlink.renamed": { tr: "İzlenen yolda dosya yeniden adlandırıldı: {path}", en: "File renamed in watched path: {path}" },
  "evt.mass_delete.message": { tr: "Yüksek hacimli dosya silme/yeniden adlandırma: {ops}+ işlem birkaç saniyede (olası ransomware/wiper)", en: "High-volume file deletion/rename: {ops}+ operations within a few seconds (possible ransomware/wiper)" },
  "evt.alert.correlation.revshell": { tr: "Korelasyon: kabuk süreci + dış ağ bağlantısı (ters kabuk şüphesi)", en: "Correlation: shell process + outbound connection (suspected reverse shell)" },
  "evt.alert.correlation.fileless_exec": { tr: "Korelasyon: bellek-içi dosya + yürütme (fileless çalıştırma)", en: "Correlation: in-memory file + execution (fileless execution)" },
  "evt.alert.correlation.privesc_shell": { tr: "Korelasyon: yetki yükseltme + kabuk yürütme", en: "Correlation: privilege escalation + shell execution" },
  "evt.alert.correlation.rootkit_evasion": { tr: "Korelasyon: gizli kernel yeteneği + izleme atlatma sinyali", en: "Correlation: covert kernel capability + monitoring evasion signal" },
  "evt.alert.correlation.data_destruction": { tr: "Korelasyon: toplu dosya imhası + izlenen yolda silme (wiper şüphesi)", en: "Correlation: mass file destruction + deletion in watched path (suspected wiper)" },
  "evt.alert.correlation.cred_exfil": { tr: "Korelasyon: kimlik bilgisi dosyasına erişim + dışa aktarım sinyali", en: "Correlation: credential file access + exfiltration signal" },
  "evt.alert.correlation.download_exec": { tr: "Korelasyon: ağdan indirme + yürütme", en: "Correlation: network download + execution" },
  "evt.alert.auto_response.suspended": { tr: "Otomatik tepki: PID {pid} askıya alındı (SIGSTOP) — {reason}", en: "Automatic response: PID {pid} suspended (SIGSTOP) — {reason}" },
  "evt.alert.auto_response.failed": { tr: "Otomatik tepki başarısız: PID {pid} askıya alınamadı — {reason}", en: "Automatic response failed: PID {pid} could not be suspended — {reason}" },
  "evt.outcome.denied": { tr: " — reddedildi (errno {errno})", en: " — denied (errno {errno})" },
  "evt.outcome.failed": { tr: " — başarısız (errno {errno})", en: " — failed (errno {errno})" },
  "evt.suppressed": { tr: "  (+{count} tekrar bastırıldı)", en: "  (+{count} repeats suppressed)" },

  /* --- Aksiyon barı --- */
  "bar.selected": { tr: "Seçili süreç:", en: "Selected process:" },
  "bar.needToken": {
    tr: "aksiyon için üst çubuğa token girin",
    en: "enter the token in the top bar to act",
  },
  "bar.pick": {
    tr: "Aksiyon (kısıtla) için listeden bir süreç seçin.",
    en: "Select a process from the list to act on.",
  },
  "bar.suspendLong": { tr: "Askıya Al (SIGSTOP)", en: "Suspend (SIGSTOP)" },
  "bar.resumeLong": { tr: "Sürdür (SIGCONT)", en: "Resume (SIGCONT)" },
  "bar.killLong": { tr: "Sonlandır (SIGKILL)", en: "Kill (SIGKILL)" },

  /* --- Süreç ağacı --- */
  "tree.procs": { tr: "süreç", en: "processes" },
  "tree.zombie": { tr: "zombi", en: "zombies" },
  "tree.filterOn": { tr: "filtre aktif", en: "filter active" },
  "tree.expand": { tr: "Aç", en: "Expand" },
  "tree.expandTitle": { tr: "Tüm dalları aç", en: "Expand all branches" },
  "tree.collapse": { tr: "Kapat", en: "Collapse" },
  "tree.collapseTitle": { tr: "Tüm dalları kapat", en: "Collapse all branches" },
  "tree.pause": { tr: "Duraklat", en: "Pause" },
  "tree.pauseTitle": {
    tr: "Ağacı dondur (satır kaymasını durdurur)",
    en: "Freeze the tree (stops row drift)",
  },
  "tree.resume": { tr: "Devam", en: "Resume" },
  "tree.resumeTitle": { tr: "Canlı güncellemeye dön", en: "Return to live updates" },
  "tree.frozen": {
    tr: "Ağaç donduruldu — yeni süreçler listeye eklenmiyor. Sağ paneldeki detaylar canlı kalır.",
    en: "Tree frozen — new processes are not added. The right-hand details stay live.",
  },
  "tree.zombieTag": { tr: "ZOMBİ", en: "ZOMBIE" },
  "tree.newProc": { tr: "Yeni süreç", en: "New process" },
  "tree.children": { tr: "alt süreç", en: "children" },
  "tree.kidsShow": { tr: "Alt süreçleri göster", en: "Show child processes" },
  "tree.kidsHide": { tr: "Alt süreçleri gizle", en: "Hide child processes" },
  "tree.noMatch": { tr: "Aramayla eşleşen süreç yok.", en: "No matching processes." },
  "tree.detailTitle": {
    tr: "Detaylı görünümü aç (event geçmişi + zaman damgaları)",
    en: "Open detailed view (event history + timestamps)",
  },
  "tree.detailAria": { tr: "PID {pid} detayını aç", en: "Open details for PID {pid}" },

  /* --- En aktif süreçler --- */
  "top.title": { tr: "En Aktif Süreçler", en: "Most Active Processes" },
  "top.unit": { tr: "syscall · kümülatif", en: "syscalls · cumulative" },
  "top.unitTip": {
    tr: "Binary başladığından beri sayılan toplam syscall. eBPF sayaçları EMBRA kernel'a bağlandığı anda sıfırdan başlar — öncesi görünmez. Boot'tan itibaren saymak için EMBRA'yı açılışta otomatik başlatın.",
    en: "Total syscalls counted since the binary started. eBPF counters start from zero when EMBRA attaches to the kernel — anything earlier is invisible. To count from boot, auto-start EMBRA at startup.",
  },
  "top.empty": { tr: "Henüz syscall sayacı toplanmadı.", en: "No syscall counters collected yet." },

  /* --- Süreç detayı (sağ panel + modal) --- */
  "ctx.title": { tr: "Süreç Detayı", en: "Process Detail" },
  "ctx.pick": {
    tr: "Süreç Ağacı, Anomaliler veya Genel Bakış üzerinden bir süreç seçin; kernel telemetrisinden gelen detayları burada görün.",
    en: "Select a process from Process Tree, Anomalies or Overview; kernel telemetry details appear here.",
  },
  "ctx.gone": {
    tr: "PID {pid} artık süreç tablosunda yok — süreç sonlanmış olabilir.",
    en: "PID {pid} is no longer in the process table — it may have exited.",
  },
  "ctx.timeline": { tr: "Zaman Çizelgesi", en: "Timeline" },
  "ctx.noEvents": {
    tr: "Bu PID için kayıtlı event yok (süreç EMBRA başlamadan önce açılmış olabilir).",
    en: "No recorded events for this PID (it may predate EMBRA).",
  },
  "ctx.risk": { tr: "Risk Skoru", en: "Risk Score" },
  "ctx.meta": { tr: "Süreç Metaverisi", en: "Process Metadata" },
  "ctx.syscalls": { tr: "Sistem Çağrıları", en: "System Calls" },
  "ctx.noSyscalls": {
    tr: "Bu süreç için henüz syscall sayacı yok.",
    en: "No syscall counters for this process yet.",
  },
  "ctx.procAlerts": { tr: "Bu Sürece Ait Alarmlar", en: "Alerts for This Process" },
  "cat.file": { tr: "dosya", en: "file" },
  "cat.net": { tr: "ağ", en: "network" },
  "cat.proc": { tr: "süreç", en: "process" },
  "cat.mem": { tr: "bellek", en: "memory" },
  "cat.sec": { tr: "güvenlik", en: "security" },
  "cat.other": { tr: "bekleme/diğer", en: "wait/other" },
  "risk.alarm": { tr: "{sev} alarm mevcut", en: "{sev} alert present" },
  "risk.crit": { tr: "kritik event (timeline)", en: "critical event (timeline)" },
  "risk.high": { tr: "yüksek önemli event (timeline)", en: "high-severity event (timeline)" },
  "risk.med": { tr: "orta önemli event (timeline)", en: "medium-severity event (timeline)" },
  "risk.none": { tr: "alarm/sinyal yok", en: "no alerts or signals" },

  /* --- Süreç detay modal'ı --- */
  "modal.ended": { tr: "SONLANMIŞ", en: "EXITED" },
  "modal.close": { tr: "Kapat", en: "Close" },
  "modal.children": { tr: "Alt süreç", en: "Children" },
  "modal.totalSyscall": { tr: "Toplam syscall", en: "Total syscalls" },
  "modal.endedState": { tr: "sonlanmış (geçmiş görünüm)", en: "exited (historical view)" },
  "modal.cmdline": { tr: "Komut satırı", en: "Command line" },
  "modal.alerts": { tr: "Alarmlar", en: "Alerts" },
  "modal.history": { tr: "Event Geçmişi", en: "Event History" },

  /* --- Sistem kaynakları --- */
  "mon.title": { tr: "Sistem Kaynakları", en: "System Resources" },
  "mon.err": {
    tr: "Sistem metrikleri alınamadı — backend erişilebilir mi?",
    en: "Could not fetch system metrics — is the backend reachable?",
  },
  "mon.wait": { tr: "Telemetri bekleniyor…", en: "Waiting for telemetry…" },
  "mon.cores": { tr: "çekirdek", en: "cores" },
  "mon.running": { tr: "aktif", en: "running" },
  "mon.tasks": { tr: "görev", en: "tasks" },
  "mon.host": { tr: "Ana Makine", en: "Hostname" },
  "mon.uptime": { tr: "Çalışma Süresi", en: "Uptime" },
  "mon.boot": { tr: "Açılış", en: "Boot" },
  "mon.load": { tr: "Yük Ort.", en: "Load Avg." },
  "mon.cpu": { tr: "İşlemci", en: "CPU" },
  "mon.os": { tr: "İşletim Sistemi", en: "Operating System" },
  "mon.kernel": { tr: "Çekirdek Sürümü", en: "Kernel Version" },
  "mon.arch": { tr: "Mimari", en: "Architecture" },
  "mon.gpu": { tr: "Ekran Kartı", en: "GPU" },
  "mon.gpus": { tr: "Ekran Kartları", en: "GPUs" },

  /* --- Ağ --- */
  "net.flowTitle": { tr: "Ağ Akışı", en: "Network Flow" },
  "net.flowSub": { tr: "connect() olayları · canlı", en: "connect() events · live" },
  "net.flowAria": { tr: "Poll başına yeni bağlantı sayısı", en: "New connections per poll" },
  "net.none": { tr: "Henüz bağlantı yakalanmadı.", en: "No connections captured yet." },
  "net.clean": { tr: "temiz", en: "clean" },
  "net.suspicious": { tr: "şüpheli", en: "suspicious" },
  "net.malicious": { tr: "zararlı", en: "malicious" },
  "net.tableTitle": {
    tr: "Aktif Bağlantılar & Tehdit Eşleşmeleri",
    en: "Active Connections & Threat Matches",
  },
  "net.connCount": { tr: "bağlantı", en: "connections" },
  "net.noMatch": { tr: "Aramayla eşleşen bağlantı yok.", en: "No matching connections." },
  "net.dstIp": { tr: "Hedef IP", en: "Dest. IP" },
  "net.count": { tr: "Sayı", en: "Count" },
  "net.cellMalicious": { tr: "Zararlı", en: "Malicious" },
  "net.cellSuspicious": { tr: "Şüpheli", en: "Suspicious" },
  "net.cellClean": { tr: "Temiz", en: "Clean" },
  "net.targets": { tr: "hedef", en: "targets" },
  "net.firstSeen": { tr: "İlk", en: "First" },
  "net.lastSeen": { tr: "Son", en: "Last" },
  "net.procCount": { tr: "süreç", en: "processes" },

  /* --- Tehdit istihbaratı --- */
  "intel.title": { tr: "Tehdit İstihbaratı (IOC / C2)", en: "Threat Intelligence (IOC / C2)" },
  "intel.degraded": { tr: "KISMİ", en: "DEGRADED" },
  "intel.err": { tr: "Feed durumu alınamadı — backend çalışıyor mu?", en: "Could not fetch feed status — is the backend running?" },
  "intel.total": { tr: "Toplam IOC", en: "Total IOCs" },
  "intel.ips": { tr: "Zararlı IP", en: "Malicious IPs" },
  "intel.domains": { tr: "Zararlı domain", en: "Malicious domains" },
  "intel.lastFetch": { tr: "Son indirme", en: "Last fetch" },
  "intel.sources": { tr: "Feed kaynakları", en: "Feed sources" },
  "intel.sourceList": { tr: "Açılışta + periyodik indirilir; sorgular lokaldir", en: "Fetched on start + periodically; lookups stay local" },
  "intel.lookup": { tr: "Sorgula", en: "Look up" },
  "intel.lookupFail": { tr: "sorgu başarısız", en: "lookup failed" },

  /* --- Sıkılaştırma --- */
  "hard.title": { tr: "Sistem Sıkılaştırma Denetimi", en: "System Hardening Audit" },
  "hard.rescan": { tr: "Yeniden Tara", en: "Rescan" },
  "hard.scanning": { tr: "Taranıyor…", en: "Scanning…" },
  "hard.scanningLong": {
    tr: "Taranıyor… (find / sürebilir, lütfen bekleyin)",
    en: "Scanning… (find / may take a while, please wait)",
  },
  "hard.firstScan": {
    tr: "İlk tarama arka planda sürüyor — birkaç saniye içinde hazır olur, ya da Yeniden Tara'ya basın.",
    en: "First scan is running in the background — ready in a few seconds, or press Rescan.",
  },
  "hard.suidTotal": { tr: "SUID/SGID dosya", en: "SUID/SGID files" },
  "hard.suidSusp": { tr: "incelenecek SUID", en: "SUID to review" },
  "hard.sshIssues": { tr: "SSH sorunu", en: "SSH issues" },
  "hard.exposed": { tr: "dışa açık port", en: "exposed ports" },
  "hard.lastScan": { tr: "Son tarama:", en: "Last scan:" },
  "hard.warnings": { tr: "Uyarılar:", en: "Warnings:" },
  "hard.sshTitle": { tr: "SSH Konfigürasyonu", en: "SSH Configuration" },
  "hard.setting": { tr: "Ayar", en: "Setting" },
  "hard.value": { tr: "Değer", en: "Value" },
  "hard.advice": { tr: "Öneri", en: "Recommendation" },
  "hard.noSshd": {
    tr: "sshd_config bulunamadı (SSH kurulu olmayabilir).",
    en: "sshd_config not found (SSH may not be installed).",
  },
  "hard.noSshFindings": { tr: "SSH bulgusu yok.", en: "No SSH findings." },
  "hard.portsTitle": { tr: "Dinlenen TCP Portları", en: "Listening TCP Ports" },
  "hard.addr": { tr: "Adres", en: "Address" },
  "hard.exposedTag": { tr: "⚠ Dışa açık", en: "⚠ Exposed" },
  "hard.localTag": { tr: "✓ Yerel", en: "✓ Local" },
  "hard.noPorts": { tr: "Dinlenen port bulunamadı.", en: "No listening ports found." },
  "hard.suidTitle": { tr: "SUID / SGID Dosyaları", en: "SUID / SGID Files" },
  "hard.path": { tr: "Yol", en: "Path" },
  "hard.mode": { tr: "İzin", en: "Mode" },
  "hard.owner": { tr: "Sahip", en: "Owner" },
  "hard.type": { tr: "Tip", en: "Type" },
  "hard.review": { tr: "İNCELE", en: "REVIEW" },
  "hard.known": { tr: "✓ bilinen", en: "✓ known" },

  /* --- Sayfa (aksiyon mesajları) --- */
  "page.noToken": {
    tr: "Önce üst çubuğa aksiyon token'ını girin (sunucu açılışında EMBRA_TOKEN olarak loglanır).",
    en: "Enter the action token in the top bar first (logged as EMBRA_TOKEN at server startup).",
  },
  "page.badToken": {
    tr: "Token geçersiz karakter içeriyor — log'daki sadece hex token'ı yapıştırın, tüm satırı değil.",
    en: "Token contains invalid characters — paste only the hex token from the log, not the whole line.",
  },
  "page.confirmKill": {
    tr: "PID {pid} SIGKILL ile öldürülecek. Emin misiniz?",
    en: "PID {pid} will be killed with SIGKILL. Are you sure?",
  },
  "page.reqFail": { tr: "İstek başarısız:", en: "Request failed:" },
  "page.noHttp": { tr: "HTTP yanıtı alınamadı", en: "No HTTP response received" },

  /* --- Ayarlar --- */
  "set.title": { tr: "Ayarlar", en: "Settings" },
  "set.desc": {
    tr: "Tercihler bu tarayıcıda saklanır (localStorage); backend'i etkilemez.",
    en: "Preferences are stored in this browser (localStorage); they do not affect the backend.",
  },
  "set.lang": { tr: "Arayüz dili", en: "Interface language" },
  "set.langDesc": {
    tr: "Backend'in ürettiği metinler (alarm sebepleri, öneriler, event mesajları) bu ayardan etkilenmez.",
    en: "Backend-generated text (alert reasons, recommendations, event messages) is not affected.",
  },
  "set.poll": { tr: "Yenileme aralığı", en: "Refresh interval" },
  "set.pollDesc": {
    tr: "Panellerin backend'den veri çekme sıklığı.",
    en: "How often panels poll the backend for data.",
  },
  "set.baseline": { tr: "Profil anomalilerini göster", en: "Show profile anomalies" },
  "set.baselineDesc": {
    tr: "Davranış profili motoru, profil dışına çıkan her süreci işaretler; normal sistem süreçlerinde gürültülü olabilir. Kapatınca Anomaliler'de yalnız Sigma + LOLBin alarmları kalır (motor arka planda çalışmaya devam eder — yalnız görünüm filtresi).",
    en: "The behavior profile engine flags any process that strays from its profile; it can be noisy for normal system processes. When off, only Sigma + LOLBin alerts remain in Anomalies (the engine keeps running — this is a display filter only).",
  },
  "set.defaultNav": { tr: "Açılış görünümü", en: "Startup view" },
  "set.defaultNavDesc": {
    tr: "Arayüz açıldığında gösterilecek ilk sekme.",
    en: "The first tab shown when the console opens.",
  },
  "set.feedLimit": { tr: "Feed satır limiti", en: "Feed row limit" },
  "set.feedLimitDesc": {
    tr: "Kernel event akışında tutulacak satır sayısı — yüksek değer daha çok geçmiş, daha yoğun liste demek.",
    en: "How many rows the kernel event feed keeps — higher means more history and a denser list.",
  },
  "set.confirmKill": { tr: "SONLANDIR onayı", en: "KILL confirmation" },
  "set.confirmKillDesc": {
    tr: "Süreç sonlandırmadan önce 'emin misiniz?' penceresi sorulsun mu. Kapatmak hızlıdır ama yanlış tıklamada telafisi yoktur.",
    en: "Ask 'are you sure?' before killing a process. Turning it off is faster but a misclick is irreversible.",
  },

  /* --- Ayarlar: backend (token gerektirir) --- */
  "set.backendSection": { tr: "Sunucu ayarları (token gerekir)", en: "Server settings (token required)" },
  "set.baselineEngine": { tr: "Davranış profili motoru", en: "Behavior profile engine" },
  "set.baselineEngineDesc": {
    tr: "Kapatınca öğrenme ve sapma tespiti tamamen durur (Sigma ve statik kurallar çalışmaya devam eder). Tespit davranışını değiştirdiği için üst çubuktaki aksiyon token'ı gerekir; durum sunucuda saklanır, restart'ta korunur.",
    en: "Turning this off fully stops learning and deviation detection (Sigma and static rules keep running). It changes detection behavior, so the action token from the top bar is required; the state is stored server-side and survives restarts.",
  },
  "set.autoSuspend": { tr: "Oto-tepki (auto-suspend)", en: "Auto-response (auto-suspend)" },
  "set.autoSuspendDesc": {
    tr: "Açıkken yüksek-güven sinyallerde hedef süreç otomatik dondurulur — öldürülmez, panelden Sürdür ile geri alınır. Token gerekir.",
    en: "When on, high-confidence signals auto-freeze the target process — not killed, reversible via Resume. Requires the token.",
  },
  "set.minSev": { tr: "Minimum önem eşiği", en: "Minimum severity threshold" },
  "set.minSevDesc": {
    tr: "Anomaliler panelinde ve rozet sayaçlarında bu eşiğin altındaki alarmlar gizlenir.",
    en: "Alerts below this threshold are hidden from the Anomalies panel and badge counters.",
  },
  "set.minSevAll": { tr: "Tümü (düşük+)", en: "All (low+)" },
  "set.minSevMed": { tr: "Orta ve üzeri", en: "Medium and above" },
  "set.minSevHigh": { tr: "Yüksek ve üzeri", en: "High and above" },
  "set.on": { tr: "Açık", en: "On" },
  "set.off": { tr: "Kapalı", en: "Off" },
  "set.reset": { tr: "Varsayılanlara dön", en: "Reset to defaults" },
  "set.autostart": { tr: "Açılışta otomatik başlat", en: "Auto-start at boot" },
  "set.autostartDesc": {
    tr: "eBPF sayaçları EMBRA başlayınca sıfırdan sayar — boot'tan itibaren izlemek için EMBRA'yı sistem servisi olarak kur. Bu, sistem düzeyinde bir işlem olduğu için buradan tek tıkla yapılamaz (arayüz sisteme yazmaz); init sistemini seç, repo'daki hazır servis dosyasıyla kur:",
    en: "eBPF counters start from zero when EMBRA starts — to monitor from boot, install EMBRA as a system service. This is a system-level operation and can't be a one-click toggle here (the UI never writes to the system); pick your init system and use the ready-made service file in the repo:",
  },
  "set.initSystem": { tr: "Servis yöneticisi", en: "Service manager" },
} satisfies Record<string, Record<Lang, string>>

export type TKey = keyof typeof dict

/* ---------- Tercihler ---------- */

// Açılış görünümü tercihi — sidebar NavId'siyle aynı değerler (settings
// açılış sekmesi olarak anlamsız, o yüzden burada yok).
export type NavPref =
  | "dashboard"
  | "alerts"
  | "baseline"
  | "novelty"
  | "tree"
  | "network"
  | "intel"
  | "hardening"

export type Prefs = {
  lang: Lang
  pollMs: number
  showBaseline: boolean
  minSev: Severity // Anomaliler panelinde gösterilecek en düşük önem
  defaultNav: NavPref
  feedLimit: number // kernel event akışındaki satır sayısı
  confirmKill: boolean // SONLANDIR öncesi onay penceresi
}

export const defaultPrefs: Prefs = {
  lang: "tr",
  pollMs: 5000,
  showBaseline: true,
  // "low" Sigma kuralları (Curl Usage gibi) av amaçlıdır ve sık tetiklenir;
  // panel varsayılanı orta+ — düşükler timeline'da durur, Ayarlar'dan açılır.
  minSev: "medium",
  defaultNav: "dashboard",
  feedLimit: 120,
  confirmKill: true,
}

const STORAGE_KEY = "embra_prefs"

type Ctx = {
  prefs: Prefs
  hydrated: boolean // localStorage okundu mu (açılış görünümü bunu bekler)
  setPref: <K extends keyof Prefs>(key: K, value: Prefs[K]) => void
  resetPrefs: () => void
  t: (key: TKey, vars?: Record<string, string | number>) => string
}

const PrefsContext = createContext<Ctx | null>(null)

export function PrefsProvider({ children }: { children: React.ReactNode }) {
  const [prefs, setPrefs] = useState<Prefs>(defaultPrefs)
  const [hydrated, setHydrated] = useState(false)

  // Hydration sonrası localStorage'dan oku (SSR/statik export uyumu).
  useEffect(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY)
      if (raw) setPrefs({ ...defaultPrefs, ...JSON.parse(raw) })
    } catch {
      /* bozuk kayıt: varsayılanlarla devam */
    }
    setHydrated(true)
  }, [])

  const value = useMemo<Ctx>(() => {
    const persist = (next: Prefs) => {
      setPrefs(next)
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(next))
      } catch {
        /* private mode vb. — kalıcılık olmadan devam */
      }
    }
    return {
      prefs,
      hydrated,
      setPref: (key, v) => persist({ ...prefs, [key]: v }),
      resetPrefs: () => persist(defaultPrefs),
      t: (key, vars) => {
        let s = dict[key][prefs.lang]
        if (vars) for (const [k, v] of Object.entries(vars)) s = s.replaceAll(`{${k}}`, String(v))
        return s
      },
    }
  }, [prefs, hydrated])

  return <PrefsContext.Provider value={value}>{children}</PrefsContext.Provider>
}

export function useI18n(): Ctx {
  const ctx = useContext(PrefsContext)
  if (!ctx) throw new Error("useI18n, PrefsProvider içinde kullanılmalı")
  return ctx
}

// Severity → çevrilmiş rozet metni (hazır büyük harf).
export function sevKey(sev: Severity): TKey {
  return `sev.${sev}` as TKey
}
