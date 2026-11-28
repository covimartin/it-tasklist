// =========================================================
// 1. THEME & BILINGUAL ENGINE (INDONESIA & ENGLISH)
// =========================================================
const APP_STORAGE_THEME = 'it_task_center_theme';
const APP_STORAGE_LANG = 'it_task_center_lang';

const I18N_DICT_EN = {
    'All Task list': 'All Task List',
    'Incident Summary': 'Incident Summary',
    'Preventive Schedule': 'Preventive Schedule',
    'Change Mgmt (RFC)': 'Change Mgmt (RFC)',
    'Live Uptime Monitor': 'Live Uptime Monitor',
    'IT Notes & Runbooks': 'IT Notes & Runbooks',
    'All Assets (360° ITAM)': 'All Assets (360° ITAM)',
    'Network Topology': 'Network Topology',
    'IPAM Subnet Grid': 'IPAM Subnet Grid',
    'Spareparts & Stock': 'Spareparts & Stock',
    'Licenses & Contracts': 'Licenses & Contracts',
    'Encrypted Vault': 'Encrypted Vault',
    'Contact': 'Contacts',
    'User & Backup DB': 'Users & DB Backup',
    'Audit Trail Log': 'Audit Trail Log',
    'Ganti Password': 'Change Password',
    'Cari Task / PIC / Keterangan': 'Search Task / PIC / Notes',
    'Kategori': 'Category',
    'Semua Kategori': 'All Categories',
    '+ Tambah Task Baru': '+ Add New Task',
    'Tambah Task IT Baru': 'Add New IT Task',
    'Task / Pekerjaan IT': 'Task / IT Activity',
    'Keterangan': 'Notes / Remarks',
    'Simpan Task': 'Save Task',
    'Simpan Perubahan': 'Save Changes',
    'Aksi': 'Actions',
    'Dari Tanggal': 'From Date',
    'Sampai Tanggal': 'To Date',
    'Aset / Perangkat': 'Asset / Device',
    'Semua Aset': 'All Assets',
    'Semua Vendor': 'All Vendors',
    '+ Catat Incident Baru': '+ Log New Incident',
    'Kelola Target SLA': 'Manage SLA Targets',
    'Kelola Category & Vendor': 'Manage Category & Vendor',
    'Nama Target SLA': 'SLA Target Name',
    'Cakupan Monitoring': 'Monitoring Scope',
    'Aktual Downtime': 'Actual Downtime',
    'Batas Max Downtime': 'Max Allowed Downtime',
    'Sisa Kuota Downtime': 'Remaining Allowance',
    'Waktu Kejadian': 'Incident Time',
    'Durasi Progress': 'Progress Duration',
    'Aset & System': 'Asset & System',
    'Category & Description': 'Category & Description',
    'Vendor & Eskalasi': 'Vendor & Escalation',
    'Tambah Sub-Menu': 'Add Sub-Menu',
    'Tambah Sub-Menu Kredensial': 'Add Credential Sub-Menu',
    'Tambah Kategori Task': 'Add Task Category',
    'Simpan': 'Save',
    'Hapus': 'Delete',
    'Distribusi Pekerjaan per Kategori (Terbanyak ke Terkecil)': 'Task Distribution by Category (Highest to Lowest)',
    '(Klik salah satu batang grafik untuk menyaring daftar task)': '(Click any chart bar to filter the task list)',
    'Kosongkan jika target selesai belum ditentukan.': 'Leave blank if target completion is not set yet.'
};

const I18N_PLACEHOLDERS_EN = {
    'Ketik kata kunci...': 'Type keywords...',
    'Nama kategori...': 'Category name...',
    'Nama sub-menu...': 'Sub-menu name...',
    'Kategori baru...': 'New category...',
    'Vendor baru...': 'New vendor...',
    'Otomatis terisi jika memilih aset...': 'Auto-filled when an asset is selected...'
};

const originalTextNodes = new WeakMap();
const originalPlaceholders = new WeakMap();

function setAppTheme(themeName) {
    const validThemes = ['slate', 'midnight', 'emerald', 'indigo', 'nordic'];
    const chosen = validThemes.includes(themeName) ? themeName : 'slate';
    document.documentElement.setAttribute('data-theme', chosen);
    try { localStorage.setItem(APP_STORAGE_THEME, chosen); } catch (e) {}
    const sel = document.getElementById('appThemeSelector');
    if (sel && sel.value !== chosen) sel.value = chosen;
}

function applyLanguageToDom(lang) {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null, false);
    let node;
    while ((node = walker.nextNode())) {
        const parentTag = node.parentElement ? node.parentElement.tagName : '';
        if (parentTag === 'SCRIPT' || parentTag === 'STYLE' || parentTag === 'TEXTAREA') continue;

        const raw = node.nodeValue;
        const trimmed = raw.trim();
        if (!trimmed) continue;

        if (!originalTextNodes.has(node)) {
            originalTextNodes.set(node, raw);
        }
        const origRaw = originalTextNodes.get(node);
        const origTrimmed = origRaw.trim();

        if (lang === 'en' && I18N_DICT_EN[origTrimmed]) {
            node.nodeValue = origRaw.replace(origTrimmed, I18N_DICT_EN[origTrimmed]);
        } else if (lang === 'id') {
            node.nodeValue = origRaw;
        }
    }

    document.querySelectorAll('input[placeholder], textarea[placeholder]').forEach(el => {
        if (!originalPlaceholders.has(el)) {
            originalPlaceholders.set(el, el.getAttribute('placeholder') || '');
        }
        const origPh = originalPlaceholders.get(el);
        if (lang === 'en' && I18N_PLACEHOLDERS_EN[origPh]) {
            el.setAttribute('placeholder', I18N_PLACEHOLDERS_EN[origPh]);
        } else if (lang === 'id') {
            el.setAttribute('placeholder', origPh);
        }
    });
}

function setAppLanguage(lang) {
    const chosen = (lang === 'en') ? 'en' : 'id';
    document.documentElement.setAttribute('lang', chosen);
    try { localStorage.setItem(APP_STORAGE_LANG, chosen); } catch (e) {}
    const sel = document.getElementById('appLangSelector');
    if (sel && sel.value !== chosen) sel.value = chosen;
    applyLanguageToDom(chosen);
}

// =========================================================
// 2. SIDEBAR ACCORDION EXCLUSIVE
// =========================================================
const SIDEBAR_ACCORDION_GROUPS = [
    { id: 'taskSubCategoriesContainer', icons: ['taskToggleIcon'], key: 'it_task_menu_tasks' },
    { id: 'hwSubMenuContainer', icons: ['hwToggleIcon'], key: 'it_task_menu_hw' },
    { id: 'swSubMenuContainer', icons: ['swToggleIcon'], key: 'it_task_menu_sw' },
    { id: 'credSubMenuContainer', icons: ['credToggleIcon', 'credFolderChevron'], key: 'it_task_menu_cred' }
];

function setSidebarSectionState(sec, isOpen) {
    const el = document.getElementById(sec.id);
    if (!el) return;
    el.style.setProperty('display', isOpen ? 'block' : 'none', 'important');
    try { localStorage.setItem(sec.key, isOpen ? 'open' : 'closed'); } catch (e) {}

    (sec.icons || []).forEach(iconId => {
        const ic = document.getElementById(iconId);
        if (ic) {
            ic.classList.toggle('bi-chevron-down', isOpen);
            ic.classList.toggle('bi-chevron-right', !isOpen);
        }
    });
}

function togglePersistentSection(containerId) {
    const container = document.getElementById(containerId);
    if (!container) return;
    const currentlyHidden = getComputedStyle(container).display === 'none';
    SIDEBAR_ACCORDION_GROUPS.forEach(sec => {
        setSidebarSectionState(sec, sec.id === containerId ? currentlyHidden : false);
    });
}

function openAddHwCatModal(sectionName) {
    const secInput = document.getElementById('addHwCatSectionInput');
    const titleEl = document.getElementById('addHwCatModalTitle');
    const modalEl = document.getElementById('addHwCatModal');
    if (secInput) secInput.value = sectionName;
    if (titleEl) titleEl.innerText = 'Tambah Sub-Menu ' + sectionName;
    if (modalEl) {
        bootstrap.Modal.getOrCreateInstance(modalEl).show();
    }
}

// =========================================================
// 3. CREDENTIAL VAULT REVEAL & RE-AUTH
// =========================================================
let pendingRevealCredId = null;
let pendingRevealCopyOnly = false;
const revealedCache = {};

function revealCredSecret(credId, criticality, copyOnly) {
    const maskEl = document.getElementById('credMask' + credId);
    const eyeEl = document.getElementById('credEye' + credId);
    const box2fa = document.getElementById('cred2faBox' + credId);

    if (!copyOnly && revealedCache[credId]) {
        delete revealedCache[credId];
        if (maskEl) maskEl.innerText = '••••••••••••';
        if (eyeEl) {
            eyeEl.classList.remove('bi-eye-slash');
            eyeEl.classList.add('bi-eye');
        }
        if (box2fa) box2fa.classList.add('d-none');
        return;
    }

    if (criticality === 'Critical') {
        pendingRevealCredId = credId;
        pendingRevealCopyOnly = copyOnly;
        document.getElementById('criticalVerifyPwInput').value = '';
        document.getElementById('criticalAuthError').classList.add('d-none');
        bootstrap.Modal.getOrCreateInstance(document.getElementById('criticalAuthModal')).show();
        return;
    }

    executeRevealRequest(credId, '', copyOnly);
}

function submitCriticalReveal() {
    const pwVal = document.getElementById('criticalVerifyPwInput').value;
    if (!pwVal) return;
    executeRevealRequest(pendingRevealCredId, pwVal, pendingRevealCopyOnly);
}

function executeRevealRequest(credId, verifyPassword, copyOnly) {
    fetch(`/reveal_credential/${credId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ verify_password: verifyPassword })
    })
    .then(async res => {
        const data = await res.json();
        if (!res.ok || !data.ok) {
            const errEl = document.getElementById('criticalAuthError');
            if (errEl) {
                errEl.innerText = data.error || 'Gagal verifikasi';
                errEl.classList.remove('d-none');
            } else {
                alert(data.error || 'Akses ditolak');
            }
            return;
        }

        const modalEl = document.getElementById('criticalAuthModal');
        if (modalEl) {
            const inst = bootstrap.Modal.getInstance(modalEl);
            if (inst) inst.hide();
        }

        if (copyOnly) {
            navigator.clipboard.writeText(data.password);
            alert('Password berhasil disalin ke clipboard (Aktivitas tercatat di Audit Trail).');
        } else {
            revealedCache[credId] = data.password;
            const maskEl = document.getElementById('credMask' + credId);
            const eyeEl = document.getElementById('credEye' + credId);
            const box2fa = document.getElementById('cred2faBox' + credId);
            const val2fa = document.getElementById('cred2faVal' + credId);
            if (maskEl) maskEl.innerText = data.password;
            if (eyeEl) {
                eyeEl.classList.remove('bi-eye');
                eyeEl.classList.add('bi-eye-slash');
            }
            if (data.secret_2fa && box2fa && val2fa) {
                val2fa.innerText = data.secret_2fa;
                box2fa.classList.remove('d-none');
            }
        }
    });
}

// =========================================================
// 4. QR CODE LABEL GENERATOR & PRINT
// =========================================================
function openQrLabelModal(assetTag, hostname, ipAddr, location) {
    const canvasDiv = document.getElementById('qrCodeCanvas');
    if (!canvasDiv) return;
    canvasDiv.innerHTML = '';
    const qrPayload = `ASSET: ${assetTag} | HOST: ${hostname} | IP: ${ipAddr} | LOC: ${location}`;
    new QRCode(canvasDiv, { text: qrPayload, width: 136, height: 136 });
    document.getElementById('qrTagText').innerText = assetTag;
    document.getElementById('qrHostText').innerText = hostname;
    document.getElementById('qrIpLocText').innerText = `${ipAddr} • ${location}`;
    bootstrap.Modal.getOrCreateInstance(document.getElementById('qrLabelModal')).show();
}

function printQrSticker() {
    const content = document.getElementById('printableQrSticker').innerHTML;
    const win = window.open('', '_blank', 'width=400,height=450');
    win.document.write(`<html><head><title>Print QR Asset Sticker</title></head><body style="text-align:center;font-family:sans-serif;padding-top:20px;">${content}<script>window.onload=function(){window.print();window.close();}<\/script></body></html>`);
    win.document.close();
}

// =========================================================
// 5. MULTI-FILE EXPLORER & TAB MANAGER (IT NOTES)
// =========================================================
const CTX = window.DASHBOARD_CTX || {};
let allNotes = CTX.notesData || [];
let openTabIds = [];
let activeNoteId = null;
let noteSaveTimer = null;

function initNotesWorkspace() {
    const fileListEl = document.getElementById('notesFileList');
    if (!fileListEl) return;
    if (allNotes.length > 0) {
        openTabIds = allNotes.slice(0, 3).map(n => n.id);
        activeNoteId = allNotes[0].id;
    }
    renderNotesExplorer();
    renderNotesTabs();
    loadActiveNoteToEditor();
}

function toggleNotesExplorer() {
    const pane = document.getElementById('notesExplorerPane');
    if (pane) pane.classList.toggle('collapsed');
}

function renderNotesExplorer() {
    const listEl = document.getElementById('notesFileList');
    if (!listEl) return;
    const q = (document.getElementById('notesSearchInput')?.value || '').toLowerCase();
    listEl.innerHTML = '';

    const filtered = allNotes.filter(n =>
        n.title.toLowerCase().includes(q) || (n.content || '').toLowerCase().includes(q)
    );

    filtered.forEach(note => {
        const div = document.createElement('div');
        div.className = 'notes-file-item' + (note.id === activeNoteId ? ' active' : '');
        div.innerHTML = `
            <div class="text-truncate small">
                <i class="bi bi-file-earmark-text text-primary me-1"></i>
                <span class="fw-semibold">${escapeHtml(note.title)}</span>
            </div>
        `;
        div.onclick = () => openNoteTab(note.id);
        listEl.appendChild(div);
    });
}

function renderNotesTabs() {
    const tabBar = document.getElementById('notesTabBar');
    if (!tabBar) return;
    tabBar.innerHTML = '';

    openTabIds.forEach(id => {
        const note = allNotes.find(n => n.id === id);
        if (!note) return;
        const tab = document.createElement('div');
        tab.className = 'notes-tab' + (id === activeNoteId ? ' active' : '');
        tab.innerHTML = `
            <span onclick="switchNoteTab(${id})"><i class="bi bi-markdown text-info me-1"></i>${escapeHtml(note.title)}</span>
            <i class="bi bi-x text-muted ms-1" onclick="closeNoteTab(event, ${id})" title="Tutup Tab"></i>
        `;
        tabBar.appendChild(tab);
    });

    const addBtn = document.createElement('button');
    addBtn.className = 'btn btn-sm btn-link text-decoration-none text-secondary px-2';
    addBtn.innerHTML = '<i class="bi bi-plus-lg"></i>';
    addBtn.title = 'Buat File Catatan Baru';
    addBtn.onclick = createNewNoteFile;
    tabBar.appendChild(addBtn);
}

function openNoteTab(noteId) {
    if (!openTabIds.includes(noteId)) openTabIds.push(noteId);
    activeNoteId = noteId;
    renderNotesExplorer();
    renderNotesTabs();
    loadActiveNoteToEditor();
}

function switchNoteTab(noteId) {
    activeNoteId = noteId;
    renderNotesExplorer();
    renderNotesTabs();
    loadActiveNoteToEditor();
}

function closeNoteTab(ev, noteId) {
    ev.stopPropagation();
    openTabIds = openTabIds.filter(id => id !== noteId);
    if (activeNoteId === noteId) {
        activeNoteId = openTabIds.length > 0 ? openTabIds[openTabIds.length - 1] : null;
    }
    renderNotesExplorer();
    renderNotesTabs();
    loadActiveNoteToEditor();
}

function loadActiveNoteToEditor() {
    const titleInput = document.getElementById('activeNoteTitleInput');
    const textarea = document.getElementById('noteContentTextarea');
    const metaEl = document.getElementById('noteMetaText');
    if (!titleInput || !textarea) return;

    const note = allNotes.find(n => n.id === activeNoteId);
    if (!note) {
        titleInput.value = '';
        titleInput.disabled = true;
        textarea.value = '';
        textarea.disabled = true;
        if (metaEl) metaEl.innerText = 'Tidak ada tab aktif';
        updateNoteStats('');
        renderNotePreview('');
        return;
    }

    titleInput.disabled = false;
    textarea.disabled = false;
    titleInput.value = note.title;
    textarea.value = note.content || '';
    if (metaEl) metaEl.innerText = `Terakhir diubah: ${note.updated_at || '-'} oleh ${note.updated_by || '-'}`;
    updateNoteStats(note.content || '');
    renderNotePreview(note.content || '');
}

function handleNoteInput() {
    const textarea = document.getElementById('noteContentTextarea');
    const badge = document.getElementById('noteSaveStatusBadge');
    const note = allNotes.find(n => n.id === activeNoteId);
    if (!note || !textarea) return;

    note.content = textarea.value;
    updateNoteStats(note.content);
    renderNotePreview(note.content);
    if (badge) {
        badge.className = 'badge bg-warning text-dark';
        badge.innerText = 'Menyimpan...';
    }

    clearTimeout(noteSaveTimer);
    noteSaveTimer = setTimeout(() => {
        fetch(`/save_note/${note.id}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ title: note.title, content: note.content })
        })
        .then(r => r.json())
        .then(data => {
            if (data.ok) {
                note.updated_at = data.updated_at;
                note.updated_by = data.updated_by;
                if (badge) {
                    badge.className = 'badge bg-success';
                    badge.innerText = 'Tersimpan';
                }
                const metaEl = document.getElementById('noteMetaText');
                if (metaEl) metaEl.innerText = `Terakhir diubah: ${data.updated_at} oleh ${data.updated_by}`;
            }
        });
    }, 650);
}

function renameActiveNoteFromInput() {
    const titleInput = document.getElementById('activeNoteTitleInput');
    const note = allNotes.find(n => n.id === activeNoteId);
    if (!note || !titleInput) return;
    const newTitle = titleInput.value.trim();
    if (!newTitle || newTitle === note.title) return;

    fetch(`/rename_note/${note.id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: newTitle })
    })
    .then(r => r.json())
    .then(data => {
        if (data.ok) {
            note.title = data.title;
            renderNotesExplorer();
            renderNotesTabs();
        }
    });
}

function createNewNoteFile() {
    const defaultName = `Catatan_IT_${allNotes.length + 1}.md`;
    const fileName = prompt('Nama file catatan baru (.md / .txt):', defaultName);
    if (!fileName) return;

    fetch('/add_note', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: fileName })
    })
    .then(r => r.json())
    .then(data => {
        if (data.ok && data.note) {
            allNotes.unshift(data.note);
            openNoteTab(data.note.id);
        }
    });
}

function deleteActiveNote() {
    const note = allNotes.find(n => n.id === activeNoteId);
    if (!note) return;
    if (!confirm(`Hapus permanen file "${note.title}"?`)) return;

    fetch(`/delete_note/${note.id}`, { method: 'POST' })
    .then(r => r.json())
    .then(data => {
        if (data.ok) {
            allNotes = allNotes.filter(n => n.id !== note.id);
            openTabIds = openTabIds.filter(id => id !== note.id);
            activeNoteId = openTabIds.length > 0 ? openTabIds[0] : (allNotes[0]?.id || null);
            if (activeNoteId && !openTabIds.includes(activeNoteId)) openTabIds.push(activeNoteId);
            renderNotesExplorer();
            renderNotesTabs();
            loadActiveNoteToEditor();
        }
    });
}

function downloadActiveNote() {
    if (!activeNoteId) return;
    window.location.href = `/export_note/${activeNoteId}`;
}

function setNoteViewMode(mode) {
    const editCol = document.getElementById('noteEditCol');
    const prevCol = document.getElementById('notePreviewCol');
    const bEdit = document.getElementById('btnModeEdit');
    const bSplit = document.getElementById('btnModeSplit');
    const bPrev = document.getElementById('btnModePreview');
    if (!editCol || !prevCol) return;

    [bEdit, bSplit, bPrev].forEach(b => b && b.classList.remove('active'));
    if (mode === 'edit') {
        editCol.className = 'col-12';
        prevCol.className = 'd-none';
        bEdit.classList.add('active');
    } else if (mode === 'split') {
        editCol.className = 'col-6';
        prevCol.className = 'col-6 border-start';
        bSplit.classList.add('active');
    } else {
        editCol.className = 'd-none';
        prevCol.className = 'col-12';
        bPrev.classList.add('active');
    }
}

function updateNoteStats(text) {
    const statsEl = document.getElementById('noteStatsText');
    if (!statsEl) return;
    const trimmed = (text || '').trim();
    const words = trimmed ? trimmed.split(/\s+/).length : 0;
    statsEl.innerText = `${words} kata | ${(text || '').length} karakter`;
}

function renderNotePreview(mdText) {
    const prevEl = document.getElementById('notePreviewRender');
    if (!prevEl) return;
    if (typeof marked !== 'undefined') {
        prevEl.innerHTML = marked.parse(mdText || '*Catatan kosong*');
    } else {
        prevEl.innerText = mdText || '';
    }
}

function escapeHtml(str) {
    return String(str || '').replace(/[&<>"']/g, m => ({ '&': '&', '<': '<', '>': '>', '"': '"', "'": ''' }[m]));
}

function initAddTaskDateTimeDefaults() {
    const addModal = document.getElementById('addTaskModal');
    if (!addModal) return;
    addModal.addEventListener('show.bs.modal', function() {
        const startInput = document.getElementById('addTaskStartDateTime');
        const endInput = document.getElementById('addTaskEndDateTime');
        const now = new Date();
        const pad = n => String(n).padStart(2, '0');
        const toLocalInput = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;

        if (startInput && !startInput.value) {
            startInput.value = toLocalInput(now);
        }
        if (endInput) {
            endInput.value = '';
        }
    });
}

document.addEventListener('DOMContentLoaded', function() {
    // Terapkan Theme & Bahasa tersimpan
    let savedTheme = 'slate';
    let savedLang = 'id';
    try {
        savedTheme = localStorage.getItem(APP_STORAGE_THEME) || 'slate';
        savedLang = localStorage.getItem(APP_STORAGE_LANG) || 'id';
    } catch (e) {}
    setAppTheme(savedTheme);
    setAppLanguage(savedLang);

    // Sidebar Accordion Eksklusif
    const activeTab = CTX.activeTab || 'tasks';
    const selectedHwSection = CTX.selectedHwSection || 'All';
    let openId = null;

    if (activeTab === 'tasks') openId = 'taskSubCategoriesContainer';
    else if (activeTab === 'hardware' && selectedHwSection === 'Hardware') openId = 'hwSubMenuContainer';
    else if (activeTab === 'hardware' && selectedHwSection === 'Software') openId = 'swSubMenuContainer';
    else if (activeTab === 'credentials') openId = 'credSubMenuContainer';
    else {
        for (const sec of SIDEBAR_ACCORDION_GROUPS) {
            try {
                if (localStorage.getItem(sec.key) === 'open') {
                    openId = sec.id;
                    break;
                }
            } catch (e) {}
        }
    }

    SIDEBAR_ACCORDION_GROUPS.forEach(sec => setSidebarSectionState(sec, sec.id === openId));
    initAddTaskDateTimeDefaults();
    initNotesWorkspace();
});