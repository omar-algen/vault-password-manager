import { useEffect, useMemo, useState } from 'react';
import {
  Alert,
  AppState,
  Modal,
  Platform,
  Pressable,
  SafeAreaView,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import AsyncStorage from '@react-native-async-storage/async-storage';
import * as Clipboard from 'expo-clipboard';
import * as Crypto from 'expo-crypto';
import * as LocalAuthentication from 'expo-local-authentication';
import * as SecureStore from 'expo-secure-store';
import CryptoJS from 'crypto-js';
import { StatusBar } from 'expo-status-bar';

type Entry = {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
};

const VAULT_KEY = 'vault.encrypted.v1';
const PIN_HASH_KEY = 'vault.pin.hash';
const PIN_SALT_KEY = 'vault.pin.salt';
const MASTER_KEY = 'vault.master.key';
const WEB_SALT_KEY = 'vault.web.salt.v1';
const WEB_VAULT_KEY = 'vault.web.data.v1';
const WEB_KDF_ITERATIONS = 310_000;

const bytesToBase64 = (bytes: Uint8Array) =>
  btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''));

const base64ToBytes = (value: string) =>
  Uint8Array.from(atob(value), (character) => character.charCodeAt(0));

const toArrayBuffer = (bytes: Uint8Array): ArrayBuffer => {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
};

const deriveWebKey = async (passphrase: string, salt: Uint8Array) => {
  const material = await globalThis.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return globalThis.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(salt),
      iterations: WEB_KDF_ITERATIONS,
      hash: 'SHA-256',
    },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
};

const encryptWebVault = async (key: CryptoKey, entries: Entry[]) => {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    key,
    new TextEncoder().encode(JSON.stringify(entries)),
  );
  return JSON.stringify({
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  });
};

const decryptWebVault = async (key: CryptoKey, encrypted: string) => {
  const { iv, ciphertext } = JSON.parse(encrypted) as {
    iv: string;
    ciphertext: string;
  };
  const plaintext = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(base64ToBytes(iv)) },
    key,
    toArrayBuffer(base64ToBytes(ciphertext)),
  );
  return JSON.parse(new TextDecoder().decode(plaintext)) as Entry[];
};

const bytesToHex = (bytes: Uint8Array) =>
  Array.from(bytes)
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');

export default function App() {
  const [ready, setReady] = useState(false);
  const [configured, setConfigured] = useState(false);
  const [unlocked, setUnlocked] = useState(false);
  const [pin, setPin] = useState('');
  const [confirmPin, setConfirmPin] = useState('');
  const [entries, setEntries] = useState<Entry[]>([]);
  const [webKey, setWebKey] = useState<CryptoKey | null>(null);
  const [search, setSearch] = useState('');
  const [editorOpen, setEditorOpen] = useState(false);
  const [editing, setEditing] = useState<Entry | null>(null);
  const [form, setForm] = useState({
    title: '',
    username: '',
    password: '',
    url: '',
    notes: '',
  });

  useEffect(() => {
    void initialize();
  }, []);

  useEffect(() => {
    const subscription = AppState.addEventListener('change', (state) => {
      if (state !== 'active') {
        setUnlocked(false);
        setPin('');
        setWebKey(null);
      }
    });
    return () => subscription.remove();
  }, []);

  const initialize = async () => {
    if (Platform.OS === 'web') {
      setConfigured(Boolean(globalThis.localStorage.getItem(WEB_SALT_KEY)));
      setReady(true);
      return;
    }
    const pinHash = await SecureStore.getItemAsync(PIN_HASH_KEY);
    setConfigured(Boolean(pinHash));
    setReady(true);
  };

  const pinHash = async (value: string, salt: string) =>
    Crypto.digestStringAsync(
      Crypto.CryptoDigestAlgorithm.SHA256,
      `${salt}:${value}`,
      { encoding: Crypto.CryptoEncoding.HEX },
    );

  const setupVault = async () => {
    if (pin.length < 8) {
      Alert.alert('كلمة مرور قصيرة', 'استخدم 8 أحرف على الأقل.');
      return;
    }
    if (pin !== confirmPin) {
      Alert.alert('الرموز غير متطابقة', 'أعد إدخال الرمز نفسه.');
      return;
    }

    if (Platform.OS === 'web') {
      const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
      const key = await deriveWebKey(pin, salt);
      globalThis.localStorage.setItem(WEB_SALT_KEY, bytesToBase64(salt));
      globalThis.localStorage.setItem(WEB_VAULT_KEY, await encryptWebVault(key, []));
      setWebKey(key);
    } else {
      const salt = bytesToHex(await Crypto.getRandomBytesAsync(16));
      const key = bytesToHex(await Crypto.getRandomBytesAsync(32));
      const hash = await pinHash(pin, salt);
      await SecureStore.setItemAsync(PIN_SALT_KEY, salt);
      await SecureStore.setItemAsync(PIN_HASH_KEY, hash);
      await SecureStore.setItemAsync(MASTER_KEY, key);
      await AsyncStorage.setItem(VAULT_KEY, CryptoJS.AES.encrypt('[]', key).toString());
    }
    setConfigured(true);
    setUnlocked(true);
    setEntries([]);
    setPin('');
    setConfirmPin('');
  };

  const unlockVault = async () => {
    if (Platform.OS === 'web') {
      const savedSalt = globalThis.localStorage.getItem(WEB_SALT_KEY);
      const encrypted = globalThis.localStorage.getItem(WEB_VAULT_KEY);
      if (!savedSalt || !encrypted) {
        Alert.alert('تعذر فتح الخزنة', 'البيانات المحلية غير متاحة.');
        return;
      }
      try {
        const key = await deriveWebKey(pin, base64ToBytes(savedSalt));
        setEntries(await decryptWebVault(key, encrypted));
        setWebKey(key);
        setUnlocked(true);
        setPin('');
      } catch {
        Alert.alert('تعذر فتح الخزنة', 'كلمة المرور خاطئة أو بيانات الخزنة تالفة.');
        setPin('');
      }
      return;
    }

    const salt = await SecureStore.getItemAsync(PIN_SALT_KEY);
    const savedHash = await SecureStore.getItemAsync(PIN_HASH_KEY);
    if (!salt || !savedHash) return;

    const hash = await pinHash(pin, salt);
    if (hash !== savedHash) {
      Alert.alert('رمز خاطئ', 'حاول مرة أخرى.');
      setPin('');
      return;
    }

    const key = await SecureStore.getItemAsync(MASTER_KEY);
    const encrypted = await AsyncStorage.getItem(VAULT_KEY);
    if (!key || !encrypted) {
      Alert.alert('تعذر فتح الخزنة', 'البيانات المحلية غير متاحة.');
      return;
    }

    try {
      const bytes = CryptoJS.AES.decrypt(encrypted, key);
      const plain = bytes.toString(CryptoJS.enc.Utf8);
      setEntries(JSON.parse(plain || '[]'));
      setUnlocked(true);
      setPin('');
    } catch {
      Alert.alert('تعذر فك التشفير', 'تعذر قراءة الخزنة المشفرة.');
    }
  };

  const unlockWithBiometrics = async () => {
    const compatible = await LocalAuthentication.hasHardwareAsync();
    const enrolled = await LocalAuthentication.isEnrolledAsync();
    if (!compatible || !enrolled) {
      Alert.alert('البصمة غير متاحة', 'فعّل البصمة في إعدادات الهاتف أو استخدم الرمز.');
      return;
    }
    const result = await LocalAuthentication.authenticateAsync({
      promptMessage: 'افتح خزنة Vault',
      cancelLabel: 'إلغاء',
    });
    if (!result.success) return;

    const key = await SecureStore.getItemAsync(MASTER_KEY);
    const encrypted = await AsyncStorage.getItem(VAULT_KEY);
    if (!key || !encrypted) return;
    const bytes = CryptoJS.AES.decrypt(encrypted, key);
    setEntries(JSON.parse(bytes.toString(CryptoJS.enc.Utf8) || '[]'));
    setUnlocked(true);
  };

  const saveEntries = async (nextEntries: Entry[]) => {
    if (Platform.OS === 'web') {
      if (!webKey) {
        throw new Error('Vault is locked');
      }
      globalThis.localStorage.setItem(
        WEB_VAULT_KEY,
        await encryptWebVault(webKey, nextEntries),
      );
      setEntries(nextEntries);
      return;
    }

    const key = await SecureStore.getItemAsync(MASTER_KEY);
    if (!key) {
      throw new Error('Master key unavailable');
    }
    await AsyncStorage.setItem(
      VAULT_KEY,
      CryptoJS.AES.encrypt(JSON.stringify(nextEntries), key).toString(),
    );
    setEntries(nextEntries);
  };

  const openNewEntry = () => {
    setEditing(null);
    setForm({ title: '', username: '', password: '', url: '', notes: '' });
    setEditorOpen(true);
  };

  const openEditEntry = (entry: Entry) => {
    setEditing(entry);
    setForm({
      title: entry.title,
      username: entry.username,
      password: entry.password,
      url: entry.url,
      notes: entry.notes,
    });
    setEditorOpen(true);
  };

  const saveEntry = async () => {
    if (!form.title.trim() || !form.password) {
      Alert.alert('بيانات ناقصة', 'أدخل اسم العنصر وكلمة المرور.');
      return;
    }
    if (editing) {
      await saveEntries(
        entries.map((entry) =>
          entry.id === editing.id
            ? { ...entry, ...form, title: form.title.trim() }
            : entry,
        ),
      );
    } else {
      const id = bytesToHex(await Crypto.getRandomBytesAsync(16));
      await saveEntries([
        { id, ...form, title: form.title.trim(), username: form.username.trim() },
        ...entries,
      ]);
    }
    setEditorOpen(false);
  };

  const deleteEntry = (entry: Entry) => {
    Alert.alert('حذف العنصر', `هل تريد حذف "${entry.title}"؟`, [
      { text: 'إلغاء', style: 'cancel' },
      {
        text: 'حذف',
        style: 'destructive',
        onPress: () => void saveEntries(entries.filter((item) => item.id !== entry.id)),
      },
    ]);
  };

  const generatePassword = async () => {
    const bytes = await Crypto.getRandomBytesAsync(20);
    const characters =
      'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*?';
    let password = '';
    bytes.forEach((byte) => {
      password += characters[byte % characters.length];
    });
    setForm((current) => ({ ...current, password }));
  };

  const resetVault = () => {
    Alert.alert(
      'مسح الخزنة بالكامل',
      'سيتم حذف جميع كلمات المرور نهائيًا. لا يمكن التراجع.',
      [
        { text: 'إلغاء', style: 'cancel' },
        {
          text: 'مسح',
          style: 'destructive',
          onPress: async () => {
            if (Platform.OS === 'web') {
              globalThis.localStorage.removeItem(WEB_SALT_KEY);
              globalThis.localStorage.removeItem(WEB_VAULT_KEY);
              setWebKey(null);
            } else {
              await Promise.all([
                SecureStore.deleteItemAsync(PIN_HASH_KEY),
                SecureStore.deleteItemAsync(PIN_SALT_KEY),
                SecureStore.deleteItemAsync(MASTER_KEY),
                AsyncStorage.removeItem(VAULT_KEY),
              ]);
            }
            setEntries([]);
            setConfigured(false);
            setUnlocked(false);
          },
        },
      ],
    );
  };

  const filteredEntries = useMemo(() => {
    const needle = search.trim().toLowerCase();
    if (!needle) return entries;
    return entries.filter((entry) =>
      [entry.title, entry.username, entry.url, entry.notes]
        .join(' ')
        .toLowerCase()
        .includes(needle),
    );
  }, [entries, search]);

  if (!ready) {
    return <SafeAreaView style={styles.container} />;
  }

  if (!configured) {
    return (
      <SafeAreaView style={styles.authScreen}>
        <StatusBar style="dark" />
        <View style={styles.brandMark}>
          <Text style={styles.brandLock}>●</Text>
        </View>
        <Text style={styles.authTitle}>أنشئ خزنتك</Text>
        <Text style={styles.authSubtitle}>كل البيانات ستُحفظ مشفرة على هذا الهاتف فقط</Text>
        <TextInput
          value={pin}
          onChangeText={setPin}
          placeholder="كلمة مرور رئيسية (8 أحرف على الأقل)"
          secureTextEntry
          autoCapitalize="none"
          style={styles.pinInput}
        />
        <TextInput
          value={confirmPin}
          onChangeText={setConfirmPin}
          placeholder="أعد كلمة المرور الرئيسية"
          secureTextEntry
          autoCapitalize="none"
          style={styles.pinInput}
        />
        <Pressable style={styles.primaryButton} onPress={setupVault}>
          <Text style={styles.primaryButtonText}>ابدأ الخزنة</Text>
        </Pressable>
      </SafeAreaView>
    );
  }

  if (!unlocked) {
    return (
      <SafeAreaView style={styles.authScreen}>
        <StatusBar style="dark" />
        <View style={styles.brandMark}>
          <Text style={styles.brandLock}>●</Text>
        </View>
        <Text style={styles.authTitle}>Vault</Text>
        <Text style={styles.authSubtitle}>أدخل رمز الخزنة للمتابعة</Text>
        <TextInput
          value={pin}
          onChangeText={setPin}
          placeholder="كلمة المرور الرئيسية"
          secureTextEntry
          autoCapitalize="none"
          style={styles.pinInput}
          onSubmitEditing={unlockVault}
        />
        <Pressable style={styles.primaryButton} onPress={unlockVault}>
          <Text style={styles.primaryButtonText}>فتح الخزنة</Text>
        </Pressable>
        {Platform.OS !== 'web' && (
          <Pressable style={styles.biometricButton} onPress={unlockWithBiometrics}>
            <Text style={styles.biometricText}>فتح بالبصمة</Text>
          </Pressable>
        )}
        <Pressable style={styles.resetButton} onPress={resetVault}>
          <Text style={styles.resetText}>مسح الخزنة وإعادة الضبط</Text>
        </Pressable>
      </SafeAreaView>
    );
  }

  return (
    <SafeAreaView style={styles.container}>
      <StatusBar style="dark" />
      <View style={styles.header}>
        <View>
          <Text style={styles.appName}>Vault</Text>
          <Text style={styles.entryCount}>
            {entries.length === 0
              ? 'الخزنة فارغة'
              : `${entries.length} عنصر محفوظ`}
          </Text>
        </View>
        <Pressable
          style={styles.lockButton}
          onPress={() => {
            setUnlocked(false);
            setPin('');
            setWebKey(null);
          }}
        >
          <Text style={styles.lockButtonText}>قفل</Text>
        </Pressable>
      </View>

      <View style={styles.searchBox}>
        <TextInput
          value={search}
          onChangeText={setSearch}
          placeholder="ابحث في خزنتك"
          style={styles.searchInput}
          placeholderTextColor="#98A2B3"
        />
      </View>

      <ScrollView contentContainerStyle={styles.list}>
        {filteredEntries.length === 0 ? (
          <View style={styles.emptyState}>
            <View style={styles.emptyIcon}>
              <Text style={styles.emptyIconText}>+</Text>
            </View>
            <Text style={styles.emptyTitle}>
              {entries.length === 0 ? 'أضف أول كلمة مرور' : 'لا توجد نتائج'}
            </Text>
            <Text style={styles.emptySubtitle}>
              {entries.length === 0
                ? 'احفظ حساباتك في مكان واحد آمن ومشفّر'
                : 'جرّب عبارة بحث أخرى'}
            </Text>
          </View>
        ) : (
          filteredEntries.map((entry) => (
            <Pressable
              key={entry.id}
              style={styles.entryCard}
              onPress={() => openEditEntry(entry)}
            >
              <View style={styles.entryIcon}>
                <Text style={styles.entryIconText}>
                  {entry.title.trim().charAt(0).toUpperCase()}
                </Text>
              </View>
              <View style={styles.entryDetails}>
                <Text style={styles.entryTitle}>{entry.title}</Text>
                <Text style={styles.entryMeta} numberOfLines={1}>
                  {entry.username || entry.url || 'كلمة مرور محفوظة'}
                </Text>
              </View>
              <Pressable
                style={styles.copyButton}
                onPress={async () => {
                  await Clipboard.setStringAsync(entry.password);
                  Alert.alert('تم النسخ', 'كلمة المرور في الحافظة.');
                }}
              >
                <Text style={styles.copyButtonText}>نسخ</Text>
              </Pressable>
            </Pressable>
          ))
        )}
      </ScrollView>

      <Pressable style={styles.fab} onPress={openNewEntry}>
        <Text style={styles.fabText}>+</Text>
      </Pressable>

      <Modal
        visible={editorOpen}
        transparent
        animationType="slide"
        onRequestClose={() => setEditorOpen(false)}
      >
        <View style={styles.modalBackdrop}>
          <View style={styles.modalSheet}>
            <View style={styles.modalHandle} />
            <View style={styles.modalHeader}>
              <Text style={styles.modalTitle}>
                {editing ? 'تعديل العنصر' : 'عنصر جديد'}
              </Text>
              <Pressable onPress={() => setEditorOpen(false)}>
                <Text style={styles.modalClose}>إغلاق</Text>
              </Pressable>
            </View>
            <ScrollView
              keyboardShouldPersistTaps="handled"
              contentContainerStyle={styles.form}
            >
              <Text style={styles.fieldLabel}>اسم الخدمة</Text>
              <TextInput
                value={form.title}
                onChangeText={(title) => setForm((current) => ({ ...current, title }))}
                placeholder="مثال: Gmail"
                style={styles.fieldInput}
              />
              <Text style={styles.fieldLabel}>اسم المستخدم أو البريد</Text>
              <TextInput
                value={form.username}
                onChangeText={(username) =>
                  setForm((current) => ({ ...current, username }))
                }
                placeholder="email@example.com"
                autoCapitalize="none"
                keyboardType="email-address"
                style={styles.fieldInput}
              />
              <Text style={styles.fieldLabel}>كلمة المرور</Text>
              <View style={styles.passwordRow}>
                <TextInput
                  value={form.password}
                  onChangeText={(password) =>
                    setForm((current) => ({ ...current, password }))
                  }
                  placeholder="أدخل كلمة المرور"
                  secureTextEntry
                  autoCapitalize="none"
                  style={[styles.fieldInput, styles.passwordInput]}
                />
                <Pressable
                  style={styles.generateButton}
                  onPress={generatePassword}
                >
                  <Text style={styles.generateText}>توليد</Text>
                </Pressable>
              </View>
              <Text style={styles.fieldLabel}>الرابط</Text>
              <TextInput
                value={form.url}
                onChangeText={(url) => setForm((current) => ({ ...current, url }))}
                placeholder="https://example.com"
                autoCapitalize="none"
                keyboardType="url"
                style={styles.fieldInput}
              />
              <Text style={styles.fieldLabel}>ملاحظات</Text>
              <TextInput
                value={form.notes}
                onChangeText={(notes) =>
                  setForm((current) => ({ ...current, notes }))
                }
                placeholder="ملاحظات اختيارية"
                multiline
                style={[styles.fieldInput, styles.notesInput]}
              />

              <Pressable style={styles.saveButton} onPress={saveEntry}>
                <Text style={styles.saveButtonText}>حفظ في الخزنة</Text>
              </Pressable>
              {editing && (
                <Pressable
                  style={styles.deleteButton}
                  onPress={() => deleteEntry(editing)}
                >
                  <Text style={styles.deleteButtonText}>حذف العنصر</Text>
                </Pressable>
              )}
            </ScrollView>
          </View>
        </View>
      </Modal>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#F7F9FC',
  },
  authScreen: {
    flex: 1,
    backgroundColor: '#F7F9FC',
    alignItems: 'center',
    justifyContent: 'center',
    paddingHorizontal: 28,
  },
  brandMark: {
    width: 76,
    height: 76,
    borderRadius: 24,
    backgroundColor: '#4F46E5',
    alignItems: 'center',
    justifyContent: 'center',
    marginBottom: 20,
  },
  brandLock: {
    color: '#FFFFFF',
    fontSize: 24,
  },
  authTitle: {
    fontSize: 28,
    fontWeight: '800',
    color: '#111827',
  },
  authSubtitle: {
    marginTop: 8,
    marginBottom: 24,
    color: '#667085',
    textAlign: 'center',
  },
  pinInput: {
    width: '100%',
    minHeight: 54,
    borderRadius: 14,
    backgroundColor: '#FFFFFF',
    borderWidth: 1,
    borderColor: '#E4E7EC',
    paddingHorizontal: 16,
    textAlign: 'center',
    fontSize: 18,
    letterSpacing: 4,
    marginBottom: 12,
  },
  primaryButton: {
    width: '100%',
    minHeight: 54,
    borderRadius: 14,
    backgroundColor: '#4F46E5',
    alignItems: 'center',
    justifyContent: 'center',
  },
  primaryButtonText: {
    color: '#FFFFFF',
    fontSize: 16,
    fontWeight: '700',
  },
  biometricButton: {
    marginTop: 12,
    paddingVertical: 12,
  },
  biometricText: {
    color: '#4F46E5',
    fontWeight: '700',
  },
  resetButton: {
    marginTop: 28,
  },
  resetText: {
    color: '#98A2B3',
  },
  header: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    paddingHorizontal: 20,
    paddingTop: 18,
    paddingBottom: 12,
  },
  appName: {
    fontSize: 28,
    fontWeight: '800',
    color: '#101828',
  },
  entryCount: {
    marginTop: 2,
    color: '#667085',
  },
  lockButton: {
    borderRadius: 10,
    backgroundColor: '#EEF2FF',
    paddingHorizontal: 14,
    paddingVertical: 9,
  },
  lockButtonText: {
    color: '#4F46E5',
    fontWeight: '700',
  },
  searchBox: {
    paddingHorizontal: 20,
  },
  searchInput: {
    height: 50,
    borderRadius: 14,
    backgroundColor: '#FFFFFF',
    borderWidth: 1,
    borderColor: '#EAECF0',
    paddingHorizontal: 16,
  },
  list: {
    paddingHorizontal: 20,
    paddingTop: 14,
    paddingBottom: 100,
  },
  emptyState: {
    alignItems: 'center',
    paddingTop: 150,
  },
  emptyIcon: {
    width: 68,
    height: 68,
    borderRadius: 34,
    backgroundColor: '#EEF2FF',
    alignItems: 'center',
    justifyContent: 'center',
  },
  emptyIconText: {
    color: '#4F46E5',
    fontSize: 32,
  },
  emptyTitle: {
    marginTop: 16,
    color: '#344054',
    fontSize: 18,
    fontWeight: '700',
  },
  emptySubtitle: {
    marginTop: 6,
    color: '#98A2B3',
  },
  entryCard: {
    minHeight: 74,
    borderRadius: 16,
    backgroundColor: '#FFFFFF',
    borderWidth: 1,
    borderColor: '#EAECF0',
    padding: 12,
    marginBottom: 10,
    flexDirection: 'row',
    alignItems: 'center',
  },
  entryIcon: {
    width: 48,
    height: 48,
    borderRadius: 14,
    backgroundColor: '#EEF2FF',
    alignItems: 'center',
    justifyContent: 'center',
  },
  entryIconText: {
    color: '#4F46E5',
    fontSize: 18,
    fontWeight: '800',
  },
  entryDetails: {
    flex: 1,
    marginHorizontal: 12,
  },
  entryTitle: {
    color: '#101828',
    fontWeight: '700',
  },
  entryMeta: {
    color: '#667085',
    marginTop: 3,
  },
  copyButton: {
    borderRadius: 8,
    backgroundColor: '#F2F4F7',
    paddingHorizontal: 10,
    paddingVertical: 8,
  },
  copyButtonText: {
    color: '#475467',
    fontWeight: '700',
  },
  fab: {
    position: 'absolute',
    right: 22,
    bottom: 28,
    width: 60,
    height: 60,
    borderRadius: 30,
    backgroundColor: '#4F46E5',
    alignItems: 'center',
    justifyContent: 'center',
  },
  fabText: {
    color: '#FFFFFF',
    fontSize: 34,
    lineHeight: 38,
  },
  modalBackdrop: {
    flex: 1,
    justifyContent: 'flex-end',
    backgroundColor: 'rgba(16, 24, 40, 0.42)',
  },
  modalSheet: {
    maxHeight: '92%',
    borderTopLeftRadius: 24,
    borderTopRightRadius: 24,
    backgroundColor: '#FFFFFF',
  },
  modalHandle: {
    alignSelf: 'center',
    width: 44,
    height: 5,
    borderRadius: 3,
    backgroundColor: '#D0D5DD',
    marginTop: 8,
  },
  modalHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    paddingHorizontal: 20,
    paddingTop: 16,
    paddingBottom: 10,
  },
  modalTitle: {
    color: '#101828',
    fontSize: 20,
    fontWeight: '800',
  },
  modalClose: {
    color: '#667085',
    fontWeight: '600',
  },
  form: {
    paddingHorizontal: 20,
    paddingBottom: 30,
  },
  fieldLabel: {
    color: '#344054',
    fontWeight: '700',
    marginTop: 12,
    marginBottom: 7,
  },
  fieldInput: {
    minHeight: 48,
    borderRadius: 12,
    borderWidth: 1,
    borderColor: '#D0D5DD',
    backgroundColor: '#FFFFFF',
    paddingHorizontal: 14,
  },
  passwordRow: {
    flexDirection: 'row',
  },
  passwordInput: {
    flex: 1,
  },
  generateButton: {
    minHeight: 48,
    borderRadius: 12,
    backgroundColor: '#EEF2FF',
    alignItems: 'center',
    justifyContent: 'center',
    paddingHorizontal: 12,
    marginLeft: 8,
  },
  generateText: {
    color: '#4F46E5',
    fontWeight: '700',
  },
  notesInput: {
    minHeight: 76,
    textAlignVertical: 'top',
    paddingTop: 12,
  },
  saveButton: {
    minHeight: 52,
    borderRadius: 13,
    backgroundColor: '#4F46E5',
    alignItems: 'center',
    justifyContent: 'center',
    marginTop: 20,
  },
  saveButtonText: {
    color: '#FFFFFF',
    fontWeight: '800',
  },
  deleteButton: {
    minHeight: 48,
    alignItems: 'center',
    justifyContent: 'center',
    marginTop: 8,
  },
  deleteButtonText: {
    color: '#D92D20',
    fontWeight: '700',
  },
});
