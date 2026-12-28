# تدقيق SELinux: ما نُفّذ وما لم يُنفّذ في دمج SukiSU Nova + SUSFS v2.3.0 + KPM على Apollo 4.19.259

هذا التقرير جواب مباشر عن السؤال: هل في النواة الأخيرة المبنية أشياء خاصة بـSELinux كان المفروض تتعمل ومتعملتش؟ الخلاصة المختصرة: **نعم، توجد فجوة وظيفية واحدة حقيقية في إخفاء SELinux، وهي إخفاء عمليتي `/sys/fs/selinux/context` و`/sys/fs/selinux/access`، إضافة إلى غياب طبقة تتبّع الأنواع الخاصة بـSUSFS. بقية منظومة الإخفاء منفّذة فعلًا عبر مسارات SukiSU الخاصة أو عبر أجزاء الرقعة التي طُبّقت حرفيًا. ووضع Enforcing نفسه سليم ومفعّل ولا علاقة له بهذه الفجوة.**

## أولًا: فصل مهم قبل المقارنة — Enforcing شيء وإخفاء SELinux شيء آخر

النواة المبنية تحمل `CONFIG_SECURITY_SELINUX=y` والخيار `CONFIG_SECURITY_SELINUX_DISABLE` غير مضبوط، أي أن SELinux يعمل فعليًا في وضع Enforcing على مستوى السياسة الحقيقية، ولم يُعطَّل أي شيء منه. هذا هو «تشغيل SELinux».

أما «إخفاء SELinux» فهو طبقة أخرى فوقه تمامًا: مجموعة خطافات تجعل التطبيقات العادية (UID ≥ 10000) ترى صورة مزيّفة عند سؤال النواة عن حالتها — صفحة الحالة (status)، وقرارات السياق والوصول (context/access)، وسجلات التدقيق (AVC logs)، ومحاولات تغيير سياق العملية (setprocattr). هذه الطبقة هي موضوع هذا التدقيق، وكون Enforcing يعمل لا يعني اكتمالها، وكون جزء منها ناقصًا لا يعني أن Enforcing متأثر.

## ثانيًا: ما الذي تتوقعه رقعة SUSFS الأصلية في SELinux؟

الرقعة المرجعية `0002-susfs-v2.3.0-4.19.patch` تحتوي خمس لمسات في SELinux (الأسطر 4860–5058 من ملف الرقعة):

1. في `security/selinux/avc.c`: تزوير سجل AVC — عند تفعيل مفتاح `susfs_is_avc_log_spoofing_enabled` وتساوي الـtsid الهدف مع SID الخاص بـKSU، يُطبع السجل سياق `u:r:priv_app:s0:c512,c768` بدل السياق الحقيقي.
2. في `security/selinux/hooks.c`: دالة وسيطة `handle_selinux_setprocattr` تُسجَّل بدل الـcallback القياسي، وتوجّه أي طلب `current` من UID ≥ 10000 (عندما يكون `ksu_selinux_hide_running` صحيحًا) إلى دالة خارجية اسمها `my_setprocattr`.
3. في `security/selinux/selinuxfs.c` (الحالة): عند فتح ملف status من UID ≥ 10000 تُقدَّم صفحة `fake_status` المزيّفة بدل الصفحة الحقيقية، مع بناء كسول للدالة عبر `initialize_fake_status()`.
4. في `selinuxfs.c` (السياق): توجيه كتابة عقدة context إلى دالة خارجية `my_write_context` بنفس الشرط.
5. في `selinuxfs.c` (الوصول): توجيه كتابة عقدة access إلى دالة خارجية `my_write_access` بنفس الشرط.

النقطة الجوهرية التي أثبتها البحث الخارجي والفحص المباشر: **الرقعة لا تعرّف الدوال الثلاث `my_setprocattr` و`my_write_context` و`my_write_access` في أي ملف منها؛ هي فقط تعلن عنها بـ`extern` وتستدعيها.** البحث الشامل في مستودع `susfs-ref` كله لم يجد لها أي تعريف، والبحث الخارجي أكّد أن نموذج SUSFS الحديث («نموذج الاستلام» takeover model) يشترط أن يصدّر KernelSU هذه الدوال الثلاث كرموز غير static من جهته، وأن غيابها يظهر تاريخيًا كخطأ ربط `undefined symbol: my_setprocattr / my_write_context / my_write_access`. أي أن الرقعة تفترض مسبقًا أن جهة KernelSU المدمجة توفر هذه الدوال، وإلا لا تعمل النقاط 2 و4 و5 مهما طُبّقت الرقعة بدقة.

## ثالثًا: المقارنة بندًا ببند — ما نُفّذ وما لم يُنفّذ

### 1) تزوير سجلات AVC — منفّذ مرتين، ويعمل بمسارين مستقلين

- مسار SUSFS: كود `avc.c` طُبّق حرفيًا كما في الرقعة (`security/selinux/avc.c:197-207`): عند تساوي tsid مع `susfs_ksu_sid` يُكتب في السجل `u:r:priv_app:s0:c512,c768`. التعريفات موجودة: `susfs_ksu_sid` و`susfs_priv_app_sid` في `drivers/kernelsu/selinux/selinux.c:249-253`، ومفتاح التفعيل `susfs_is_avc_log_spoofing_enabled` في `fs/susfs.c:1605`. لكن لاحظ: المفتاح يُعرَّف بـ`DEFINE_STATIC_KEY_FALSE` أي **معطّل افتراضيًا**، ولا يُفعَّل إلا إذا أرسل userspace أمر `susfs_set_avc_log_spoofing` عبر الـsupercall (`drivers/kernelsu/supercall/supercall.c:155`). فالكود موجود، لكن تفعيله الفعلي رهن بمنظومة SUSFS في userspace.
- مسار SukiSU البديل: ميزة `avc_spoof` الخاصة بـSukiSU مفعّلة افتراضيًا (`ksu_avc_spoof_enabled = true` في `feature/avc_spoof.c:42`) وتعيد كتابة tsid الخاص بـ`su` و`ksu` إلى `priv_app` قبل وصوله لسجل التدقيق (`avc_spoof.c:55-65`). ولأن `CONFIG_KPROBES` غير مضبوط في بنائنا، يعمل هذا المسار عبر خطاف `slow_avc_audit` المشترك: الدالة `ksu_init_slow_avc_audit_hook()` تُستدعى دائمًا من خيط تهيئة `selinux_hide` (انظر البند 5)، وتعيد توجيه استدعاءات `avc_has_perm` و`avc_has_perm_flags` و`avc_has_extended_perms` إلى معالج يعيد كتابة الـtsid ثم يستدعي الأصل (`downstream/slow_avc_audit_defs.h:175-211`)، وداخل هذا المعالج تُستدعى أيضًا `ksu_avc_spoof_rewrite_tsid()` (`slow_avc_audit_defs.h:46`).

النتيجة: تزوير سجلات AVC **مغطى عمليًا بمسار SukiSU حتى لو بقي مفتاح SUSFS مطفأً**، وهو أوسع نطاقًا لأنه يعالج SIDي `su` و`ksu` معًا بينما مسار SUSFS يعالج `ksu_sid` فقط.

### 2) صفحة الحالة المزيّفة (fake status) — منفّذ ويعمل

كود `selinuxfs.c` طُبّق كما في الرقعة: في `sel_open_handle_status` (`security/selinux/selinuxfs.c:229-256`) يُقدَّم `fake_status` لأي UID ≥ 10000 عندما يكون `ksu_selinux_hide_running` صحيحًا، مع بناء كسول عبر `initialize_fake_status()` عند أول فتح. والرموز المطلوبة كلها معرّفة في جهة SukiSU تحت `#ifdef CONFIG_KSU_SUSFS` في `feature/selinux_hide.c:259-294` (الدوال `fake_status` و`fake_status_initialize_key` و`initialize_fake_status`). خيط التهيئة يستدعي `initialize_fake_status()` ويضع `ksu_selinux_hide_running = true` عند نجاح بناء الصفحة (`selinux_hide.c:399-409`)، وتُفعَّل ميزة البناء الكسول مبكرًا في `ksu_selinux_hide_init()` (`selinux_hide.c:463-466`). الصفحة المزيّفة تُبنى بنسخ الحقيقية ثم فرض `enforcing = 1` (`selinux_hide.c:241-250`)، فتظهر للتطبيقات حالة Enforcing متسقة.

فارق دقيق لصالح مسار SUSFS هنا: شرطه هو UID ≥ 10000 وعلم التشغيل فقط، **دون اشتراط Seccomp**، بينما بديل SukiSU غير الخاص بـSUSFS (خطف fops لفتح status في `selinux_hide.c:296-356`) يشترط Seccomp أيضًا. في بنائنا يعمل مسار النواة الخاص بـSUSFS، وهو الأوسع.

### 3) اعتراض setprocattr — أُزيل مرجع SUSFS، لكن SukiSU يعوّضه بآلية خاصة أضيق

ما حدث أثناء الدمج موثق في `REPORT.md` وفي تعليقات الكود نفسها: مرجع `my_setprocattr` أُزيل من `security/selinux/hooks.c` (التعليق عند الأسطر 104–111، والتسجيل القياسي `LSM_HOOK_INIT(setprocattr, selinux_setprocattr)` عند الأسطر 7188–7190) لأن الدالة غير موجودة في شجرة SukiSU هذه، وبقاؤها كان سيوقف الربط بخطأ `undefined symbol` الذي حدث فعلًا أثناء البناء الأول.

لكن هذا لا يعني غياب إخفاء setprocattr؛ فبديل SukiSU **نشط فعليًا في هذا البناء** للأسباب التالية:

- اختيار ملف الخطافات في `drivers/kernelsu/ksu.c:184-194`: عند `CONFIG_KSU_LSM_SECURITY_HOOKS=y` (وهي مضبوطة في `out/.config`) ونواة 4.19 (بين 4.2 و6.8) يُضمَّن ملف `hook/lsm_hooks_list.c` حصرًا.
- هذا الملف يثبّت غلافًا حول خطاف setprocattr في قائمة LSM الحية: `LSM_HACK_INIT(setprocattr, ksu_setprocattr)` عند `lsm_hooks_list.c:364-365`، والغلاف يستدعي `ksu_hide_setprocattr_inline(name, value, size)` **قبل** تمرير الطلب للدالة الأصلية (`lsm_hooks_list.c:85-95`).
- الدالة الداخلية (`feature/selinux_hide.c:37-71`) تفسد السياق المطلوب تعيينه (تضع `;` في الموضع الثاني) فيفشل طلبه كسياق غير صالح، وذلك عندما يجتمع: الميزة مفعّلة، والعملية تحت Seccomp، وUID ≥ 10000، والاسم `current`، والسياق يطابق قائمة الأنواع/القواعد المتعقَّبة.
- القوائم المتعقَّبة تُملأ فعليًا: خيط التهيئة يزرع نوعي `KERNEL_SU_DOMAIN` و`KERNEL_SU_FILE` وقاعدة `init`/`adb_data_file` (`selinux_hide.c:372-380`)، وكل أوامر سياسة لاحقة عبر `rules.c` تمر بـ`ksu_add_shit_to_list` (`selinux/rules.c:592` و`671`) فتدخل نفس القوائم. كذلك خطاف `inode_setxattr` مفعّل بنفس النمط لعمليات وضع وسم SELinux على الملفات (`lsm_hooks_list.c:140-156` و`367-368`، و`selinux_hide.c:73-121`).

الفارق عن تصميم SUSFS الأصلي: مسار الرقعة كان سيوجّه الطلب كاملًا إلى `my_setprocattr` بشرط UID وعلم التشغيل فقط، أما البديل النشط فهو **أضيق** في نقطتين: يشترط أن تكون Seccomp مفعّلة على الخيط المنفّذ (التعريف `ksu_is_seccomp_enabled()` في `kernel_compat.h:198`، وعلى ARM64 هو فحص `TIF_SECCOMP`)، ويقتصر على السياقات المطابقة للقوائم المتعقَّبة. عمليًا معظم عمليات التطبيقات تأتي من عمليات Zygote تحت فلتر Seccomp، فالفرق محدود، لكنه قائم نظريًا لعمليات UID ≥ 10000 بلا Seccomp.

التصنيف الدقيق: **مستبدَل جزئيًا بآلية SukiSU، وليس غيابًا كاملًا.**

### 4) إخفاء context وaccess — الفجوة الحقيقية الوحيدة: لم يُنفّذ

هذا هو البند الذي كان يجب أن يُعمل ولم يُعمل، لسببين متسلسلين:

- السبب الأول (جهة الرقعة): توجيه `handle_sel_write_context` و`handle_sel_write_access` إلى `my_write_context` و`my_write_access` لم يُطبَّق؛ أُزيلت الاستدعاءات كما أُزيل مرجع `my_setprocattr`، فبقي في `selinuxfs.c` التسجيل القياسي المباشر: جدول `write_op[]` يشير إلى `sel_write_context` (`selinuxfs.c:801`) و`sel_write_access` (`selinuxfs.c:796`)، وجسما الدالتين قياسيان تمامًا بلا أي تحويل (`selinuxfs.c:617-651` و`838-887`).
- السبب الثاني (جهة SukiSU): بديل SukiSU الخاص بهذه النقطة موجود ومكتمل ككود — خطف fops لدالة `selinux_transaction_write` في `feature/selinux_hide.c:123-214`، وهو يعالج عقدتي context وaccess تحديدًا (أرقام العقد 5 و6 مطابقة لترقيم 4.19 الحالي)، يفسد السياقات المتعقَّبة، ويعيد ضبط رقم التسلسل في ردّ access — **لكنه لا يُهيَّأ أبدًا في بناء SUSFS**. ففي خيط التهيئة (`selinux_hide.c:398-413`) الفرع الخاص بـ`CONFIG_KSU_SUSFS` يكتفي ببناء fake-status ورفع العلم، بينما استدعاءا `ksu_init_hook_sel_handle_status_ops_open()` و`ksu_init_hook_transaction_ops_write()` محصوران في فرع `#else` (أي عندما لا تكون SUSFS مفعّلة)، والتعليق يصرّح بالافتراض: «رقعة النواة تخدم status/context/access بنفسها فلا حاجة لخطف fops». هذا الافتراض صحيح في التصميم الأصلي للرقعة فقط إذا وُجدت دوال `my_*`، وهي غير موجودة في هذا المزيج؛ فوقع الافتراض على فراغ.

الأثر العملي: أي تطبيق (UID ≥ 10000) يسأل النواة عبر `/sys/fs/selinux/context` عن سياق حساس مثل سياق KSU يحصل على رد قياسي صادق (السياق صالح وقانوني)، وعبر `/sys/fs/selinux/access` يحصل على قرار الوصول الحقيقي للزوج المطلوب، بينما صفحة status التي يقرأها مزيّفة. هذا التباين نفسه سطح كشف: أدوات الكشف المتقدمة لا تكتفي بقراءة status بل تستعلم context/access لسياقات معروفة الحساسية، وستحصل هنا على إجابات حقيقية.

للإنصاف: هذا القصور موثّق أصلًا في تقرير الدمج السابق (`REPORT.md`، القسم 2.2، البند خامسًا) بوصفه حلًا اضطراريًا للربط، لكن التوثيق لم يصرّح بأن بديل SukiSU لعمليتي context/access معطّل بدوره في وضع SUSFS — وهذه هي الإضافة التي يثبتها هذا التدقيق.

### 5) تتبّع أنواع SUSFS وخرائط الوصول في sepolicy — مفقود، وأثره ثانوي حاليًا

في `drivers/kernelsu/selinux/sepolicy.c` عطّلت استدعاءتا `susfs_add_sus_avd_allowed_by_type` (السطر 348) و`susfs_add_sus_type` (السطر 1044) وبقيتا كتعليقين مع ملاحظة «غير متوفرة في هذا المزيج». والفحص أكّد أن الدالتين غير معرّفتين في `fs/susfs.c` ولا في أي ملف بالرقعة المرجعية. أثر ذلك: خريطة الـbitmap التي تبنيها SUSFS لكل نوع/صنف (والتي تُفترض مرجعًا لقرارات التزوير في نموذج الاستلام) تبقى فارغة. لكن عمليًا اليوم هذا الأثر ثانوي لسببين: أولًا، دوال `my_*` التي كانت ستستهلك هذه الخريطة غائبة أصلًا (البند 4)، وثانيًا، SukiSU يحتفظ بقوائم تتبّع خاصة به تُملأ من نفس أوامر السياسة (البند 3) وتقوم مقامها في مسارات setprocattr/setxattr النشطة.

### 6) ما ليس فجوة أصلًا

حتى لا تختلط الصورة: الرقعة الأصلية لا تمسّ عقد create/relabel/user/member/validate_trans، ولا `getprocattr`، وبديل SukiSU بدوره لا يمسّها؛ فهي قياسية في التصميمين معًا وليست نقصًا في هذا الدمج. كذلك سطر `extern bool ksu_selinux_hide_enabled` في `selinuxfs.c:49` بقية إعلانية من الرقعة لا تُستخدم في أي قرار، ووجودها غير ضار.

## رابعًا: جدول الخلاصة

| الميزة | ما تتوقعه رقعة SUSFS | حالتها في هذه النواة | الحكم |
|---|---|---|---|
| تزوير سجل AVC | tsid الخاص بـKSU يُطبع كـpriv_app عند تفعيل مفتاح SUSFS | الكود مطبّق حرفيًا لكن مفتاحه مطفأ افتراضيًا حتى يفعّله userspace؛ ومسار SukiSU (`avc_spoof` + خطاف `slow_avc_audit`) نشط ومفعّل افتراضيًا ويعالج SIDي su وksu | **منفّذ (بمسار SukiSU النشط)** |
| fake status | تقديم صفحة مزيّفة لـUID ≥ 10000 | مطبّق في `selinuxfs.c` مع تعريفات SukiSU للرموز وبناء كسول وتهيئة في خيط التهيئة | **منفّذ ويعمل** |
| إخفاء setprocattr | توجيه لـ`my_setprocattr` | مرجع SUSFS محذوف، لكن غلاف LSM الخاص بـSukiSU نشط في الملف المُضمَّن فعليًا (`lsm_hooks_list.c`) ويفسد السياقات المتعقَّبة قبل الأصل؛ أضيق بشرط Seccomp والقوائم | **مستبدَل جزئيًا** |
| إخفاء context | توجيه لـ`my_write_context` | لا توجد الدالة ولا التوجيه، وبديل SukiSU (خطف transaction) معطّل عمدًا في وضع SUSFS | **غير منفّذ — فجوة** |
| إخفاء access | توجيه لـ`my_write_access` | كالبند السابق تمامًا | **غير منفّذ — فجوة** |
| تتبّع SUS_TYPE وAVD | دوال `susfs_add_sus_type` و`susfs_add_sus_avd_allowed_by_type` | الدالتان غير موجودتين في المزيج واستدعاءاتهما معلّقة؛ قوائم SukiSU الخاصة تقوم مقامها في المسارات النشطة | **مفقود، أثره ثانوي حاليًا** |
| Enforcing | — | `CONFIG_SECURITY_SELINUX=y` و`DISABLE` غير مضبوط | **سليم، خارج نطاق الفجوة** |

## خامسًا: لماذا حدثت الفجوة؟ (التشخيص الجذري)

الفجوة ليست خطأ نسخ في تطبيق الرقعة، بل **عدم توافق معماري بين نموذجين**: رقعة SUSFS بهذا الإصدار مصممة على نموذج «الاستلام» الذي يفترض أن KernelSU يصدّر دوال `my_*` غير static، بينما شجرة SukiSU Nova المدمجة هنا تعمل بنموذجها الخاص (`ksu_patch_text` وخطافات LSM يدوية وقوائم تتبع داخلية) ولا تصدّر هذه الدوال. البحث الخارجي وثّق أن هذا التعارض معروف بين فروع SukiSU الرئيسية ونموذج SUSFS الحديث، وأن المعالجة القياسية في منظومات أخرى إما تثبيت إصدارات متقابلة متوافقة أو نقل تعريفات `my_*` من فرع KernelSU المصمم لـSUSFS. في دمجنا حُلّت المشكلة عند مستوى الربط (حذف المراجع) دون إكمالها عند مستوى الوظيفة، لأن افتراض «النواة تخدم context/access» بقي معلّقًا على دوال غير موجودة.

## سادسًا: خيارات الإصلاح إن أردت تنفيذها لاحقًا (لم يُنفَّذ أيٌّ منها في هذا التدقيق)

الخيار الأصغر والأقرب لتصميم الشجرة الحالية: تفعيل خطف المعاملات الخاص بـSukiSU في وضع SUSFS أيضًا، أي استدعاء `ksu_init_hook_transaction_ops_write()` داخل فرع `CONFIG_KSU_SUSFS` في خيط التهيئة (`selinux_hide.c:399-413`) مع الإبقاء على مسار النواة الحالي لصفحة status. هذا تغيير موضعي صغير، ويعيد إخفاء context/access بمنطق SukiSU نفسه (فساد السياقات المتعقَّبة وضبط رقم التسلسل)، لكنه يظل أضيق من نموذج `my_*` الكامل بشرطَي Seccomp والقوائم.

الخيار الأكمل والأعلى مخاطرة: نقل تعريفات `my_setprocattr` و`my_write_context` و`my_write_access` (غير static) مع غلافات `handle_sel_write_*` ودالتي تتبّع SUSFS من فرع KernelSU المتوافق مع نموذج الاستلام، وإعادة إدخالها في `hooks.c` و`selinuxfs.c`. هذا يطابق تصميم الرقعة حرفيًا لكنه يصطدم بنموذج SukiSU الحالي القائم على `ksu_patch_text`، ويحتاج تدقيق تعارضات أوسع من تعديل موضعي.

وخيار الإبقاء على الوضع الحالي مقبول فقط مع علمك الصريح بأن سطح الكشف عبر context/access مكشوف، وأنك تعتمد في الإخفاء على: fake-status النشط، ومسارَي AVC النشطَين، وغلافَي setprocattr/setxattr النشطَين بشرطَيهما.

للتحقق الميداني على الجهاز من أي إصلاح مستقبلي، الاختبار الحاسم يُجرى من عملية تطبيقية UID ≥ 10000 تحت Seccomp (لا من شل روت): كتابة السياق الحساس في عقدة context وملاحظة الرد، وكتابة زوج مصدر/هدف حساسين في عقدة access وملاحظة بتات القرار ورقم التسلسل، ومقارنتها بصفحة status المقروءة من العملية نفسها.

## سابعًا: الأدلة المختصرة

الشجرة: `security/selinux/avc.c:37-41,197-207`؛ `security/selinux/hooks.c:104-111,7188-7190`؛ `security/selinux/selinuxfs.c:45-51,229-256,617,796,801,838`؛ `drivers/kernelsu/feature/selinux_hide.c:37-121,123-214,259-294,359-421`؛ `drivers/kernelsu/hook/lsm_hooks_list.c:85-95,140-156,357-368`؛ `drivers/kernelsu/ksu.c:184-194,323-324`؛ `drivers/kernelsu/downstream/slow_avc_audit_defs.h:33-47,175-211`؛ `drivers/kernelsu/feature/avc_spoof.c:42,55-65,249-265`؛ `drivers/kernelsu/kernel_compat.h:198`؛ `drivers/kernelsu/selinux/sepolicy.c:348,1044`؛ `drivers/kernelsu/selinux/selinux.c:249-253`؛ `fs/susfs.c:1605-1625`؛ `out/.config` (قيم `CONFIG_KSU_SUSFS=y` و`CONFIG_KSU_LSM_SECURITY_HOOKS=y` و`CONFIG_SECURITY_SELINUX=y` وعدم ضبط `CONFIG_KPROBES`).

المرجع الخارجي: الرقعة الأصلية `susfs-ref/patches/lge-sm8250-29902cf733dc/0002-susfs-v2.3.0-4.19.patch` الأسطر 4860–5058 (إعلانات `extern` واستدعاءات فقط، بلا أي تعريف للدوال الثلاث)، وتوثيق نموذج الاستلام في مستودع Lokitla (اشتراط تصدير KernelSU للدوال الثلاث غير static وخطأ `undefined symbol` عند غيابها).
