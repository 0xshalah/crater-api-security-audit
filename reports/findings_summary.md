# Findings Summary

Laporan ini merangkum **kondisi pra-mitigasi (baseline)**. Semua angka dan status dihitung dari `reports/coverage_matrix.csv`; `reports/coverage_matrix_post_mitigation.csv` memuat hasil setelah patch remediasi.

Bukti mentah `evidence/security_audit_evidence.jsonl` berasal dari **run pasca-mitigasi** (`phase = post-mitigation`) dan dipakai untuk membuktikan temuan baseline tidak lagi muncul setelah remediasi. Karena itu verdict di evidence memang berbeda dari status baseline; `harness/verify_artifacts.py` memeriksa kesesuaian evidence dengan matriks pasca-mitigasi, bukan dengan baseline.

## Ringkasan

- Total Test ID: **24**
- Confirmed: **10**
- Not Confirmed: **10**
- Not Applicable: **4**

## Total per Tipe Kontrol

| Tipe Kontrol | Jumlah Test ID |
|---|---:|
| BOLA | 11 |
| BFLA | 7 |
| NA | 4 |
| CONTROL-ONLY | 2 |
| **Total** | **24** |

## Total per Rekomendasi Status

| Rekomendasi Status | Jumlah Test ID |
|---|---:|
| Confirmed | 10 |
| Not Confirmed | 10 |
| Not Applicable | 4 |
| **Total** | **24** |

## Detail per Test ID

| Test ID | Endpoint | Method | Tipe Kontrol | HTTP Status | Rekomendasi Status |
|---|---|---|---|---:|---|
| BOLA-H1 | /customers | GET | BOLA | 200 | Not Confirmed |
| BOLA-H2 | /customers | GET | BOLA | 200 | Not Confirmed |
| BOLA-P1 | /items | POST | BOLA | 200 | Not Confirmed |
| BOLA-CTRL-DEL-CUSTOMERS | /customers/6 | DELETE | NA | 500 | Not Applicable |
| BOLA-CTRL-DEL-INVOICES | /invoices/18 | DELETE | NA | 500 | Not Applicable |
| BOLA-CTRL-DEL-ITEMS | /items/7 | DELETE | NA | 500 | Not Applicable |
| BOLA-CTRL-DEL-ESTIMATES | /estimates/12 | DELETE | NA | 500 | Not Applicable |
| BOLA-CLONE-INV | /invoices/18/clone | POST | BOLA | 201 | Confirmed |
| BFLA-CLONE-INV-LOW | /invoices/1/clone | POST | BFLA | 403 | Not Confirmed |
| BFLA-F9-DISK | /disks | GET | BFLA | 403 | Not Confirmed |
| BFLA-F10-BACKUP | /backups | GET | BFLA | 403 | Not Confirmed |
| BFLA-F11-UPDATE | /check/update | GET | BFLA | 401 | Not Confirmed |
| BFLA-F4-USER | /users | GET | BFLA | 403 | Not Confirmed |
| BFLA-MAIL2 | /company/mail/config | GET | BFLA | 200 | Confirmed |
| BFLA-COMP2 | /transfer/ownership/3 | POST | BFLA | 200 | Confirmed |
| CANARY-BOLA-INV | /invoices/18 | GET | CONTROL-ONLY | 403 | Not Confirmed |
| CANARY-BFLA-DISK | /disks | GET | CONTROL-ONLY | 403 | Not Confirmed |
| BOLA-DEL-CUSTOMERS | /customers/delete | POST | BOLA | 200 | Confirmed |
| BOLA-DEL-ITEMS | /items/delete | POST | BOLA | 200 | Confirmed |
| BOLA-DEL-INVOICES | /invoices/delete | POST | BOLA | 200 | Confirmed |
| BOLA-DEL-ESTIMATES | /estimates/delete | POST | BOLA | 200 | Confirmed |
| BOLA-DEL-EXPENSES | /expenses/delete | POST | BOLA | 200 | Confirmed |
| BOLA-DEL-PAYMENTS | /payments/delete | POST | BOLA | 200 | Confirmed |
| BOLA-DEL-RECURRING-INVOICES | /recurring-invoices/delete | POST | BOLA | 200 | Confirmed |

## Temuan Terkonfirmasi

- **BOLA-CLONE-INV** — `POST /invoices/18/clone` (HTTP 201): `CloneInvoiceController` hanya mengecek ability `create` level kelas tanpa validasi izin baca terhadap source invoice.
- **BFLA-MAIL2** — `GET /company/mail/config` (HTTP 200): `GetCompanyMailConfigurationController` tidak memiliki pemanggilan `authorize()` maupun `isOwner()`.
- **BFLA-COMP2** — `POST /transfer/ownership/3` (HTTP 200): inversi logika `if ($user->hasCompany())` menyebabkan penolakan transfer kepemilikan yang sah.
- **Batch delete BOLA** — `POST /customers/delete`, `/items/delete`, `/invoices/delete`, `/estimates/delete`, `/expenses/delete`, `/payments/delete`, dan `/recurring-invoices/delete` (HTTP 200, DB mutated): menghapus record milik tenant 2 tanpa verifikasi `company_id` di database.
