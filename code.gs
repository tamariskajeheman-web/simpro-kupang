// =========================================================================
// CODE.GS - BACKEND UTAMA SIMPRO (MODULAR TERSTRUKTUR DALAM 1 FILE)
// Membutuhkan setup.gs di project Google Apps Script yang sama
// =========================================================================

// -------------------------------------------------------------------------
// BAGIAN 1: AUTH & SECURITY SERVICE
// -------------------------------------------------------------------------

// =========================================================================
// AUTH & SECURITY SERVICE - SIMPRO BACKEND
// Login server-side, token HMAC, otorisasi admin, register, & lupa sandi
// =========================================================================

var AUTH_TOKEN_TTL_MS = 24 * 60 * 60 * 1000; // 24 jam

/**
 * Mengambil atau membuat secret key penandatanganan token di Script Properties.
 */
function getAuthSecret_() {
  var props = PropertiesService.getScriptProperties();
  var secret = props.getProperty('SIMPRO_AUTH_SECRET');
  if (!secret) {
    secret = Utilities.getUuid() + '-' + Utilities.getUuid();
    props.setProperty('SIMPRO_AUTH_SECRET', secret);
  }
  return secret;
}

/**
 * Membuat HMAC SHA-256 token berbasis payload username|role|expiredAt.
 */
function signAuthToken_(username, role) {
  var exp = Date.now() + AUTH_TOKEN_TTL_MS;
  var payloadStr = JSON.stringify({ u: String(username), r: String(role), e: exp });
  var payloadB64 = Utilities.base64EncodeWebSafe(payloadStr);
  var sigBytes = Utilities.computeHmacSha256Signature(payloadB64, getAuthSecret_());
  var sigB64 = Utilities.base64EncodeWebSafe(sigBytes);
  return payloadB64 + '.' + sigB64;
}

/**
 * Memvalidasi token autentikasi dan memeriksa status user di sheet Users.
 */
function verifyAuthToken(token) {
  if (!token || typeof token !== 'string' || token.indexOf('.') === -1) {
    return { valid: false, message: 'Token tidak ditemukan.' };
  }

  var parts = token.split('.');
  if (parts.length !== 2) {
    return { valid: false, message: 'Format token tidak valid.' };
  }

  var payloadB64 = parts[0];
  var sigB64 = parts[1];
  var expectedBytes = Utilities.computeHmacSha256Signature(payloadB64, getAuthSecret_());
  var expectedSig = Utilities.base64EncodeWebSafe(expectedBytes);

  if (sigB64 !== expectedSig) {
    return { valid: false, message: 'Tanda tangan token tidak sah.' };
  }

  var decodedBytes = Utilities.base64DecodeWebSafe(payloadB64);
  var decodedStr = Utilities.newBlob(decodedBytes).getDataAsString();
  var payload;
  try {
    payload = JSON.parse(decodedStr);
  } catch (e) {
    return { valid: false, message: 'Isi token rusak.' };
  }

  var username = payload && payload.u ? String(payload.u) : '';
  var exp = payload && payload.e ? Number(payload.e) : 0;
  if (!username || isNaN(exp) || Date.now() > exp) {
    return { valid: false, message: 'Sesi login berakhir. Silakan masuk ulang.' };
  }

  var users = readSheetRows(SHEET_NAMES.USERS, HEADERS_USERS);
  var matchedUser = null;
  for (var i = 0; i < users.length; i++) {
    if (String(users[i].username).toLowerCase() === String(username).toLowerCase()) {
      matchedUser = users[i];
      break;
    }
  }

  if (!matchedUser) {
    return { valid: false, message: 'Akun pengguna tidak ditemukan.' };
  }

  return {
    valid: true,
    username: matchedUser.username,
    role: matchedUser.role || 'petugas',
    user: sanitizeUser(matchedUser)
  };
}

/**
 * Memastikan pemanggil aksi sensitif adalah Admin terautentikasi.
 */
function requireAdminAuth(params) {
  var auth = verifyAuthToken(params && params.authToken ? String(params.authToken) : '');
  if (!auth.valid) {
    return { ok: false, message: auth.message || 'Akses ditolak.' };
  }
  if (String(auth.role).toLowerCase() !== 'admin') {
    return { ok: false, message: 'Khusus Administrator.' };
  }
  return { ok: true, actor: auth };
}

/**
 * Menghapus field sensitif (password) sebelum objek user dikirim ke client.
 */
function sanitizeUser(userObj) {
  if (!userObj) return null;
  return {
    name: userObj.name || '',
    email: userObj.email || '',
    whatsapp: userObj.whatsapp || '',
    nik: userObj.nik || '',
    username: userObj.username || '',
    role: userObj.role || 'petugas',
    avatar: userObj.avatar || 'Felix'
  };
}

/**
 * Handler Login server-side.
 */
function handleLogin(params) {
  var usernameInput = String(params.username || '').trim();
  var passwordInput = String(params.password || '');
  if (!usernameInput || !passwordInput) {
    return responseJSON({ result: 'error', message: 'Username dan sandi wajib diisi.' });
  }

  var users = readSheetRows(SHEET_NAMES.USERS, HEADERS_USERS);
  var foundUser = null;
  for (var i = 0; i < users.length; i++) {
    if (String(users[i].username).toLowerCase() === usernameInput.toLowerCase()) {
      foundUser = users[i];
      break;
    }
  }

  if (foundUser && String(foundUser.password) === passwordInput) {
    var role = foundUser.role || 'petugas';
    return responseJSON({
      result: 'success',
      user: sanitizeUser(foundUser),
      authToken: signAuthToken_(foundUser.username, role)
    });
  }

  return responseJSON({ result: 'error', message: 'Username atau Sandi salah.' });
}

/**
 * Handler Registrasi akun petugas baru dengan LockService.
 */
function handleRegister(params) {
  var username = String(params.username || '').trim();
  var name = String(params.name || '').trim();
  var password = String(params.password || '');

  if (!username || !name || !password) {
    return responseJSON({ result: 'error', message: 'Nama, username, dan password wajib diisi.' });
  }

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    var users = readSheetRows(SHEET_NAMES.USERS, HEADERS_USERS);
    for (var i = 0; i < users.length; i++) {
      if (String(users[i].username).toLowerCase() === username.toLowerCase()) {
        return responseJSON({ result: 'error', message: 'Username sudah dipakai.' });
      }
    }

    var newUser = {
      name: name,
      email: String(params.email || '').trim(),
      whatsapp: String(params.whatsapp || '').trim(),
      nik: String(params.nik || '').trim(),
      username: username,
      password: password,
      role: 'petugas',
      avatar: 'Felix'
    };

    appendMappedRow(SHEET_NAMES.USERS, HEADERS_USERS, newUser);
    return responseJSON({ result: 'success', message: 'Registrasi berhasil.' });
  } finally {
    lock.releaseLock();
  }
}

/**
 * Handler Permintaan Lupa Sandi ke sheet Inbox.
 */
function handleForgotPassword(params) {
  var ident = String(params.identifier || '').trim().toLowerCase();
  var msgText = String(params.message || '').trim();
  if (!ident || !msgText) {
    return responseJSON({ result: 'error', message: 'Identifier dan pesan wajib diisi.' });
  }

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    var users = readSheetRows(SHEET_NAMES.USERS, HEADERS_USERS);
    var foundUser = null;
    for (var i = 0; i < users.length; i++) {
      if (
        String(users[i].username).toLowerCase() === ident ||
        String(users[i].email).toLowerCase() === ident
      ) {
        foundUser = users[i];
        break;
      }
    }

    var inboxId = generateSequentialId([SHEET_NAMES.INBOX], 'MSG');
    var inboxParams = {
      id: inboxId,
      date: new Date().toISOString().split('T')[0],
      username: foundUser ? foundUser.username : ident,
      message: msgText,
      wa: foundUser ? (foundUser.whatsapp || '-') : '-',
      email: foundUser ? (foundUser.email || ident) : ident,
      status: 'Belum Diproses'
    };

    appendMappedRow(SHEET_NAMES.INBOX, HEADERS_INBOX, inboxParams);
    return responseJSON({ result: 'success', id: inboxId });
  } finally {
    lock.releaseLock();
  }
}


// -------------------------------------------------------------------------
// BAGIAN 2: REPORT SERVICE & PAGINATION
// -------------------------------------------------------------------------

// =========================================================================
// REPORT SERVICE - SIMPRO BACKEND
// Menangani penyimpanan laporan (IB/PKB/Kelahiran), ID sekuensial, & filter/pagination
// =========================================================================

/**
 * Mengambil seluruh laporan terurut dari terbaru beserta statistik ringkas.
 */
function getAllReportsSorted() {
  var rIB = readSheetRows(SHEET_NAMES.IB, HEADERS_IB);
  var rPKB = readSheetRows(SHEET_NAMES.PKB, HEADERS_PKB);
  var rLahir = readSheetRows(SHEET_NAMES.KELAHIRAN, HEADERS_KELAHIRAN);

  var allReports = rIB.concat(rPKB).concat(rLahir);
  allReports.sort(function(a, b) {
    var dateDiff = new Date(b.Tanggal) - new Date(a.Tanggal);
    if (!isNaN(dateDiff) && dateDiff !== 0) return dateDiff;
    return String(b.ID_Sistem).localeCompare(String(a.ID_Sistem));
  });

  return {
    reports: allReports,
    stats: {
      ib: rIB.length,
      pkb: rPKB.length,
      kelahiran: rLahir.length,
      total: allReports.length
    }
  };
}

/**
 * Filter dan pagination murni di backend (Limit & Offset).
 */
function getReportsFiltered(params) {
  var bundle = getAllReportsSorted();
  var list = bundle.reports;

  var fLayanan = String(params.layanan || 'Semua').trim();
  var fTgl = String(params.tanggal || '').trim();
  var fBulan = String(params.bulan || 'Semua').trim();
  var fTahun = String(params.tahun || 'Semua').trim();
  var fKec = String(params.kecamatan || 'Semua').trim();
  var fDesa = String(params.desa || 'Semua').trim();
  var fSearch = String(params.search || '').trim().toLowerCase();

  var filtered = list.filter(function(r) {
    if (!r.Tanggal) return false;
    if (fLayanan !== 'Semua' && r.Layanan !== fLayanan) return false;

    if (fTgl && r.Tanggal !== fTgl) return false;
    if (!fTgl && (fBulan !== 'Semua' || fTahun !== 'Semua')) {
      var d = new Date(r.Tanggal);
      if (isNaN(d.getTime())) return false;
      var rBulan = String(d.getMonth() + 1);
      if (rBulan.length < 2) rBulan = '0' + rBulan;
      var rTahun = String(d.getFullYear());
      if (fBulan !== 'Semua' && rBulan !== fBulan) return false;
      if (fTahun !== 'Semua' && rTahun !== fTahun) return false;
    }

    if (fKec !== 'Semua' && r.Kecamatan !== fKec) return false;
    if (fDesa !== 'Semua' && r.Lokasi !== fDesa) return false;

    if (fSearch) {
      var haystack = (
        String(r.ID_Sistem) + ' ' +
        String(r.Peternak) + ' ' +
        String(r.ID_Hewan) + ' ' +
        String(r.ID_Eartag)
      ).toLowerCase();
      if (haystack.indexOf(fSearch) === -1) return false;
    }

    return true;
  });

  var limit = parseInt(params.limit, 10);
  var offset = parseInt(params.offset, 10);
  if (isNaN(limit) || limit <= 0) limit = 25;
  if (isNaN(offset) || offset < 0) offset = 0;

  var pagedItems = filtered.slice(offset, offset + limit);

  return responseJSON({
    result: 'success',
    items: pagedItems,
    total: filtered.length,
    limit: limit,
    offset: offset,
    stats: bundle.stats
  });
}

var DRIVE_FOLDER_NAME = 'SIMPRO_Dokumentasi';

/**
 * Mengambil atau membuat folder khusus dokumentasi foto SIMPRO di Google Drive.
 */
function getOrCreatePhotoFolder_() {
  var folders = DriveApp.getFoldersByName(DRIVE_FOLDER_NAME);
  if (folders.hasNext()) return folders.next();
  return DriveApp.createFolder(DRIVE_FOLDER_NAME);
}

/**
 * Mengonversi Data URL Base64 menjadi file gambar di Google Drive dan mengembalikan URL tampilan HD.
 */
function saveBase64PhotoToDrive_(dataUrl, fileBaseName) {
  var match = String(dataUrl).match(/^data:(image\/[a-zA-Z0-9.+-]+);base64,(.+)$/);
  if (!match) return String(dataUrl);

  var mimeType = match[1];
  var base64Body = match[2];
  var ext = mimeType.indexOf('png') > -1 ? 'png' : (mimeType.indexOf('webp') > -1 ? 'webp' : 'jpg');
  var bytes = Utilities.base64Decode(base64Body);
  var blob = Utilities.newBlob(bytes, mimeType, fileBaseName + '.' + ext);

  var folder = getOrCreatePhotoFolder_();
  var file = folder.createFile(blob);
  file.setSharing(DriveApp.Access.ANYONE_WITH_LINK, DriveApp.Permission.VIEW);
  return 'https://drive.google.com/thumbnail?id=' + file.getId() + '&sz=w1280';
}

/**
 * Mengekstrak ID file Google Drive dari berbagai format URL Drive.
 */
function extractDriveFileId_(urlStr) {
  var s = String(urlStr || '').trim();
  var m1 = s.match(/[?&]id=([a-zA-Z0-9_-]+)/);
  if (m1) return m1[1];
  var m2 = s.match(/\/d\/([a-zA-Z0-9_-]+)/);
  if (m2) return m2[1];
  return '';
}

/**
 * Mengambil file gambar dari Drive sebagai Base64 Data URL (untuk unduh & embed Excel).
 */
function handleGetImageBase64(params) {
  var url = String(params.url || '').trim();
  if (!url) return responseJSON({ result: 'error', message: 'URL gambar kosong.' });

  if (url.indexOf('data:image/') === 0) {
    return responseJSON({ result: 'success', base64: url });
  }

  var fileId = extractDriveFileId_(url);
  if (!fileId) {
    return responseJSON({ result: 'error', message: 'ID file Google Drive tidak dikenali.' });
  }

  var file = DriveApp.getFileById(fileId);
  var blob = file.getBlob();
  var mimeType = blob.getContentType() || 'image/jpeg';
  var b64 = Utilities.base64Encode(blob.getBytes());
  return responseJSON({
    result: 'success',
    base64: 'data:' + mimeType + ';base64,' + b64,
    mimeType: mimeType
  });
}

/**
 * Menyimpan laporan baru ke tab layanan masing-masing (IB / PKB / Kelahiran).
 * Foto Base64 otomatis disimpan ke Google Drive (HD) agar bebas batas 50.000 karakter sel sheet.
 */
function handleSubmitReport(params) {
  var lay = String(params.Layanan || 'IB').trim();
  var sName = (lay === 'PKB') ? SHEET_NAMES.PKB : ((lay === 'Kelahiran') ? SHEET_NAMES.KELAHIRAN : SHEET_NAMES.IB);
  var tHeaders = (lay === 'PKB') ? HEADERS_PKB : ((lay === 'Kelahiran') ? HEADERS_KELAHIRAN : HEADERS_IB);

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    var payloadCopy = {};
    for (var k in params) {
      if (Object.prototype.hasOwnProperty.call(params, k)) {
        payloadCopy[k] = params[k];
      }
    }

    var incomingId = String(payloadCopy.ID_Sistem || '').trim();
    if (!incomingId || incomingId.indexOf('SIMPRO-OFF-') === 0 || incomingId === 'AUTO') {
      payloadCopy.ID_Sistem = generateSequentialId(
        [SHEET_NAMES.IB, SHEET_NAMES.PKB, SHEET_NAMES.KELAHIRAN],
        'SIMPRO'
      );
    }

    var foto = String(payloadCopy.Foto_Dokumentasi || '');
    if (foto.indexOf('data:image/') === 0) {
      payloadCopy.Foto_Dokumentasi = saveBase64PhotoToDrive_(foto, payloadCopy.ID_Sistem + '_' + Date.now());
    } else if (foto.length > 49500) {
      return responseJSON({
        result: 'error',
        message: 'Ukuran foto terlalu besar untuk sel Google Sheets.'
      });
    }

    appendMappedRow(sName, tHeaders, payloadCopy);
    return responseJSON({
      result: 'success',
      idSistem: payloadCopy.ID_Sistem,
      fotoUrl: payloadCopy.Foto_Dokumentasi || ''
    });
  } finally {
    lock.releaseLock();
  }
}

/**
 * Memperbarui laporan eksisting berdasarkan ID_Sistem.
 * Hak akses B1: Petugas hanya dapat mengedit miliknya sendiri; Admin dapat mengedit semua.
 */
function handleUpdateReport(params, auth) {
  var idSistem = String(params.ID_Sistem || '').trim();
  var lay = String(params.Layanan || '').trim();
  if (!idSistem || !lay) {
    return responseJSON({ result: 'error', message: 'ID_Sistem dan Layanan wajib diisi.' });
  }

  var sName = (lay === 'PKB') ? SHEET_NAMES.PKB : ((lay === 'Kelahiran') ? SHEET_NAMES.KELAHIRAN : SHEET_NAMES.IB);
  var tHeaders = (lay === 'PKB') ? HEADERS_PKB : ((lay === 'Kelahiran') ? HEADERS_KELAHIRAN : HEADERS_IB);

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    var sheet = getSheetCaseInsensitive(sName);
    if (!sheet || sheet.getLastRow() <= 1) {
      return responseJSON({ result: 'error', message: 'Data laporan tidak ditemukan di sheet.' });
    }

    var data = sheet.getDataRange().getDisplayValues();
    var actualHeaders = data[0];
    var colMap = resolveColumnMap(actualHeaders, tHeaders);
    var idIdx = colMap.ID_Sistem;
    var userIdx = colMap.Username;
    var isAdmin = String(auth.role).toLowerCase() === 'admin';

    var targetRowIdx = -1;
    for (var i = 1; i < data.length; i++) {
      if (String(data[i][idIdx]).trim() === idSistem) {
        targetRowIdx = i;
        break;
      }
    }

    if (targetRowIdx === -1) {
      return responseJSON({ result: 'error', message: 'Laporan dengan ID tersebut tidak ditemukan.' });
    }

    var rowOwner = String(data[targetRowIdx][userIdx] || '').trim();
    if (!isAdmin && rowOwner.toLowerCase() !== String(auth.username).toLowerCase()) {
      return responseJSON({ result: 'error', message: 'Akses ditolak: Anda hanya dapat mengedit laporan Anda sendiri.' });
    }

    var updatedRow = data[targetRowIdx].slice();
    var editableFields = [
      'Tanggal', 'Peternak', 'Kontak', 'Kecamatan', 'Lokasi', 'GPS',
      'Spesies', 'ID_Hewan', 'ID_Eartag', 'Bangsa_Induk',
      'IB_Ke', 'Bangsa_Pejantan', 'ID_Pejantan', 'ID_Pembuatan',
      'Tgl_IB_Lalu', 'Pelapor_IB_Lalu', 'Hasil_PKB', 'Usia_Kebuntingan',
      'Nama_Pedet', 'Status_Lahir'
    ];

    for (var f = 0; f < editableFields.length; f++) {
      var fieldName = editableFields[f];
      if (colMap[fieldName] !== undefined && colMap[fieldName] > -1 && params[fieldName] !== undefined) {
        updatedRow[colMap[fieldName]] = params[fieldName];
      }
    }

    var fotoIdx = colMap.Foto_Dokumentasi;
    var finalFoto = updatedRow[fotoIdx] || '';
    if (fotoIdx > -1) {
      if (String(params.clearFoto) === 'true') {
        finalFoto = '';
      } else if (params.Foto_Dokumentasi && String(params.Foto_Dokumentasi).indexOf('data:image/') === 0) {
        finalFoto = saveBase64PhotoToDrive_(params.Foto_Dokumentasi, idSistem + '_' + Date.now());
      } else if (params.Foto_Dokumentasi !== undefined && String(params.Foto_Dokumentasi).trim() !== '') {
        finalFoto = String(params.Foto_Dokumentasi);
      }
      updatedRow[fotoIdx] = finalFoto;
    }

    sheet.getRange(targetRowIdx + 1, 1, 1, updatedRow.length).setValues([updatedRow]);

    var updatedObj = {};
    for (var k = 0; k < tHeaders.length; k++) {
      var h = tHeaders[k];
      updatedObj[h] = updatedRow[colMap[h]] !== undefined ? String(updatedRow[colMap[h]]) : '';
    }

    return responseJSON({ result: 'success', report: updatedObj });
  } finally {
    lock.releaseLock();
  }
}


// -------------------------------------------------------------------------
// BAGIAN 3: USER & INBOX SERVICE
// -------------------------------------------------------------------------

// =========================================================================
// USER & INBOX SERVICE - SIMPRO BACKEND
// Pembaruan profil mandiri, manajemen pengguna admin, & penyelesaian inbox
// =========================================================================

/**
 * Update profil oleh user yang sedang login (tervalidasi token).
 */
function handleUpdateProfile(params) {
  var auth = verifyAuthToken(params.authToken ? String(params.authToken) : '');
  if (!auth.valid) {
    return responseJSON({ result: 'error', message: auth.message });
  }

  var targetUsername = String(auth.username);
  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    var sheet = getSheetCaseInsensitive(SHEET_NAMES.USERS);
    if (!sheet || sheet.getLastRow() <= 1) return responseJSON({ result: 'error', message: 'Sheet Users tidak ditemukan.' });

    var data = sheet.getDataRange().getDisplayValues();
    var colMap = resolveColumnMap(data[0], HEADERS_USERS);
    var uIdx = colMap.username;

    for (var i = 1; i < data.length; i++) {
      if (String(data[i][uIdx]).toLowerCase() === targetUsername.toLowerCase()) {
        if (params.name !== undefined) sheet.getRange(i + 1, colMap.name + 1).setValue(params.name);
        if (params.email !== undefined) sheet.getRange(i + 1, colMap.email + 1).setValue(params.email);
        if (params.whatsapp !== undefined) sheet.getRange(i + 1, colMap.whatsapp + 1).setValue(params.whatsapp);
        if (params.avatar !== undefined) sheet.getRange(i + 1, colMap.avatar + 1).setValue(params.avatar);
        if (params.password) sheet.getRange(i + 1, colMap.password + 1).setValue(params.password);

        var updatedUser = {
          name: params.name !== undefined ? params.name : data[i][colMap.name],
          email: params.email !== undefined ? params.email : data[i][colMap.email],
          whatsapp: params.whatsapp !== undefined ? params.whatsapp : data[i][colMap.whatsapp],
          nik: data[i][colMap.nik] || '',
          username: data[i][uIdx],
          role: data[i][colMap.role] || 'petugas',
          avatar: params.avatar !== undefined ? params.avatar : (data[i][colMap.avatar] || 'Felix')
        };

        return responseJSON({ result: 'success', user: updatedUser });
      }
    }
    return responseJSON({ result: 'error', message: 'User tidak ditemukan.' });
  } finally {
    lock.releaseLock();
  }
}

/**
 * Edit data/role/sandi user oleh Administrator.
 */
function handleAdminEditUser(params) {
  var check = requireAdminAuth(params);
  if (!check.ok) return responseJSON({ result: 'error', message: check.message });

  var oldUsername = String(params.oldUsername || '').trim();
  if (!oldUsername) return responseJSON({ result: 'error', message: 'Username target wajib diisi.' });

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    var sheet = getSheetCaseInsensitive(SHEET_NAMES.USERS);
    if (!sheet || sheet.getLastRow() <= 1) return responseJSON({ result: 'error', message: 'Sheet Users tidak ditemukan.' });

    var data = sheet.getDataRange().getDisplayValues();
    var colMap = resolveColumnMap(data[0], HEADERS_USERS);
    var uIdx = colMap.username;

    for (var i = 1; i < data.length; i++) {
      if (String(data[i][uIdx]).toLowerCase() === oldUsername.toLowerCase()) {
        if (params.name !== undefined) sheet.getRange(i + 1, colMap.name + 1).setValue(params.name);
        if (params.email !== undefined) sheet.getRange(i + 1, colMap.email + 1).setValue(params.email);
        if (params.whatsapp !== undefined) sheet.getRange(i + 1, colMap.whatsapp + 1).setValue(params.whatsapp);
        if (params.role !== undefined) sheet.getRange(i + 1, colMap.role + 1).setValue(params.role);
        if (params.password) sheet.getRange(i + 1, colMap.password + 1).setValue(params.password);
        return responseJSON({ result: 'success' });
      }
    }
    return responseJSON({ result: 'error', message: 'User target tidak ditemukan.' });
  } finally {
    lock.releaseLock();
  }
}

/**
 * Hapus akun user oleh Administrator (dicegah menghapus diri sendiri).
 */
function handleDeleteUser(params) {
  var check = requireAdminAuth(params);
  if (!check.ok) return responseJSON({ result: 'error', message: check.message });

  var targetUsername = String(params.targetUsername || '').trim();
  if (targetUsername.toLowerCase() === String(check.actor.username).toLowerCase()) {
    return responseJSON({ result: 'error', message: 'Tidak dapat menghapus akun sendiri.' });
  }

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    var sheet = getSheetCaseInsensitive(SHEET_NAMES.USERS);
    if (!sheet || sheet.getLastRow() <= 1) return responseJSON({ result: 'error' });

    var data = sheet.getDataRange().getDisplayValues();
    var colMap = resolveColumnMap(data[0], HEADERS_USERS);
    var uIdx = colMap.username;

    for (var i = 1; i < data.length; i++) {
      if (String(data[i][uIdx]).toLowerCase() === targetUsername.toLowerCase()) {
        sheet.deleteRow(i + 1);
        return responseJSON({ result: 'success' });
      }
    }
    return responseJSON({ result: 'error', message: 'User tidak ditemukan.' });
  } finally {
    lock.releaseLock();
  }
}

/**
 * Reset kata sandi user oleh Administrator.
 */
function handleAdminResetPassword(params) {
  var check = requireAdminAuth(params);
  if (!check.ok) return responseJSON({ result: 'error', message: check.message });

  var targetUsername = String(params.targetUsername || '').trim();
  var newPassword = String(params.newPassword || '');
  if (!targetUsername || !newPassword) {
    return responseJSON({ result: 'error', message: 'Username dan sandi baru wajib diisi.' });
  }

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    var sheet = getSheetCaseInsensitive(SHEET_NAMES.USERS);
    if (!sheet || sheet.getLastRow() <= 1) return responseJSON({ result: 'error' });

    var data = sheet.getDataRange().getDisplayValues();
    var colMap = resolveColumnMap(data[0], HEADERS_USERS);
    var uIdx = colMap.username;
    var pIdx = colMap.password;

    for (var i = 1; i < data.length; i++) {
      if (String(data[i][uIdx]).toLowerCase() === targetUsername.toLowerCase()) {
        sheet.getRange(i + 1, pIdx + 1).setValue(newPassword);
        return responseJSON({ result: 'success' });
      }
    }
    return responseJSON({ result: 'error', message: 'User tidak ditemukan.' });
  } finally {
    lock.releaseLock();
  }
}

/**
 * Menandai pesan bantuan di Inbox sebagai 'Telah Diselesaikan'.
 */
function handleResolveMessage(params) {
  var check = requireAdminAuth(params);
  if (!check.ok) return responseJSON({ result: 'error', message: check.message });

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    var sheet = getSheetCaseInsensitive(SHEET_NAMES.INBOX);
    if (!sheet || sheet.getLastRow() <= 1) return responseJSON({ result: 'error' });

    var data = sheet.getDataRange().getDisplayValues();
    var colMap = resolveColumnMap(data[0], HEADERS_INBOX);
    var idIdx = colMap.id;
    var statusIdx = colMap.status;

    for (var i = 1; i < data.length; i++) {
      if (String(data[i][idIdx]) === String(params.idMsg)) {
        sheet.getRange(i + 1, statusIdx + 1).setValue('Telah Diselesaikan');
        return responseJSON({ result: 'success' });
      }
    }
    return responseJSON({ result: 'error', message: 'Pesan tidak ditemukan.' });
  } finally {
    lock.releaseLock();
  }
}

/**
 * Mengambil daftar user ter-sanitasi (tanpa password) khusus untuk Admin.
 */
function getSanitizedUsers() {
  var users = readSheetRows(SHEET_NAMES.USERS, HEADERS_USERS);
  return users.map(function(u) {
    return sanitizeUser(u);
  });
}


// -------------------------------------------------------------------------
// BAGIAN 4: BANNER SERVICE
// -------------------------------------------------------------------------

// =========================================================================
// BANNER SERVICE - SIMPRO BACKEND
// Mengelola unggah dan hapus foto banner dashboard (khusus Admin)
// =========================================================================

function handleUploadBanner(params) {
  var check = requireAdminAuth(params);
  if (!check.ok) return responseJSON({ result: 'error', message: check.message });

  var imageData = String(params.image || '');
  if (!imageData) return responseJSON({ result: 'error', message: 'Data gambar kosong.' });
  if (imageData.length > 49500) {
    return responseJSON({ result: 'error', message: 'Ukuran gambar banner melebihi batas sel Google Sheets.' });
  }

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    appendMappedRow(SHEET_NAMES.BANNERS, HEADERS_BANNERS, { image_data: imageData });
    return responseJSON({ result: 'success' });
  } finally {
    lock.releaseLock();
  }
}

function handleDeleteBanners(params) {
  var check = requireAdminAuth(params);
  if (!check.ok) return responseJSON({ result: 'error', message: check.message });

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    var sheet = getSheetCaseInsensitive(SHEET_NAMES.BANNERS);
    if (sheet && sheet.getLastRow() > 1) {
      sheet.deleteRows(2, sheet.getLastRow() - 1);
    }
    return responseJSON({ result: 'success' });
  } finally {
    lock.releaseLock();
  }
}


// -------------------------------------------------------------------------
// BAGIAN 5: ROUTER UTAMA (doGet & doPost)
// -------------------------------------------------------------------------

// =========================================================================
// CODE.GS - CONTROLLER UTAMA SIMPRO BACKEND (GOOGLE APPS SCRIPT WEB APP)
// =========================================================================

function doGet(e) {
  try {
    var params = (e && e.parameter) ? e.parameter : {};
    var action = params.action;

    if (action === 'getAllData') {
      var auth = verifyAuthToken(params.authToken ? String(params.authToken) : '');
      if (!auth.valid) {
        return responseJSON({ result: 'error', code: 'UNAUTHORIZED', message: auth.message });
      }

      var bundle = getAllReportsSorted();
      var isAdmin = String(auth.role).toLowerCase() === 'admin';

      return responseJSON({
        result: 'success',
        reports: bundle.reports,
        stats: bundle.stats,
        banners: readSheetRows(SHEET_NAMES.BANNERS, HEADERS_BANNERS),
        users: isAdmin ? getSanitizedUsers() : [],
        inbox: isAdmin ? readSheetRows(SHEET_NAMES.INBOX, HEADERS_INBOX) : []
      });
    }

    if (action === 'getReports') {
      var authRep = verifyAuthToken(params.authToken ? String(params.authToken) : '');
      if (!authRep.valid) {
        return responseJSON({ result: 'error', code: 'UNAUTHORIZED', message: authRep.message });
      }
      return getReportsFiltered(params);
    }

    if (action === 'getNextId') {
      var authId = verifyAuthToken(params.authToken ? String(params.authToken) : '');
      if (!authId.valid) {
        return responseJSON({ result: 'error', code: 'UNAUTHORIZED', message: authId.message });
      }
      return responseJSON({
        result: 'success',
        nextId: generateSequentialId(
          [SHEET_NAMES.IB, SHEET_NAMES.PKB, SHEET_NAMES.KELAHIRAN],
          'SIMPRO'
        )
      });
    }

    if (action === 'getImageBase64') {
      var authImg = verifyAuthToken(params.authToken ? String(params.authToken) : '');
      if (!authImg.valid) {
        return responseJSON({ result: 'error', code: 'UNAUTHORIZED', message: authImg.message });
      }
      return handleGetImageBase64(params);
    }

    return ContentService.createTextOutput("SIMPRO Server Online & Active (Modular v2).");
  } catch (err) {
    return responseJSON({ result: 'error', message: err.toString() });
  }
}

function doPost(e) {
  try {
    var params = (e && e.parameter) ? e.parameter : {};
    var action = params.action;

    if (action === 'login') return handleLogin(params);
    if (action === 'register') return handleRegister(params);
    if (action === 'forgotPasswordRequest') return handleForgotPassword(params);

    if (action === 'submitReport') {
      var authSub = verifyAuthToken(params.authToken ? String(params.authToken) : '');
      if (!authSub.valid) {
        return responseJSON({ result: 'error', code: 'UNAUTHORIZED', message: authSub.message });
      }
      return handleSubmitReport(params);
    }

    if (action === 'updateReport') {
      var authUpd = verifyAuthToken(params.authToken ? String(params.authToken) : '');
      if (!authUpd.valid) {
        return responseJSON({ result: 'error', code: 'UNAUTHORIZED', message: authUpd.message });
      }
      return handleUpdateReport(params, authUpd);
    }

    if (action === 'updateProfile') return handleUpdateProfile(params);
    if (action === 'adminEditUser') return handleAdminEditUser(params);
    if (action === 'deleteUser') return handleDeleteUser(params);
    if (action === 'adminResetPassword') return handleAdminResetPassword(params);
    if (action === 'resolveMessage') return handleResolveMessage(params);
    if (action === 'uploadBanner') return handleUploadBanner(params);
    if (action === 'deleteBanners') return handleDeleteBanners(params);

    return responseJSON({ result: 'error', message: 'Aksi tidak dikenali.' });
  } catch (err) {
    return responseJSON({ result: 'error', message: err.toString() });
  }
}


