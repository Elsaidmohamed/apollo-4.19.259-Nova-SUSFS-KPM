# تقرير كامل: SukiSU Nova + SUSFS v2.3.0 + KPM على نواة Apollo ‏4.19.259

هذا التقرير يوثّق البناء الذي انتهى بحزمة تعمل على الجهاز فعليًا: نواة Xiaomi Mi 10T (Apollo) مبنية على Linux 4.19.259 (شجرة ROOT252 / Immensity-X) مع SukiSU Nova v3.0.0 مدمجًا، وSUSFS v2.3.0 (نسخة Non-GKI المعدّلة لـ4.19) مفعّلًا، وجسر KPM مفعّلًا داخل النواة، وصورة النواة مخترقة بـ KernelPatch حتى يتعرف المدير على KPM ويحمّل الوحدات. أكّد مالك الجهاز بعد التفليش أن KPM وSUSFS يعملان بنجاح مع SukiSU Nova، وأن ADB root وLSM hooks وSELinux Enforcing وNyaZygisk والكاميرا والواي فاي تعمل.

## 1) إعدادات البناء الكاملة

### 1.1 الأدوات والبيئة

الأدوات المستخدمة هي Clang وLLVM وLLD بإصدار 14.0.6 (حزمة `clang+llvm-14.0.6-aarch64-linux-gnu` الرسمية)، وسلسلة الإصدار النصية كما ظهرت في بانر النواة: ‏`clang version 14.0.6 ... Target: aarch64-unknown-linux-gnu`. بُنيت النواة بأسلوب تزايدي من مجلد `out/` المحفوظ من بناء ROOT252 السابق، دون أي `make clean` أو `make mrproper` ودون حذف `out/.config`، وذلك التزامًا بشرط التوثيق الأصلي. ولأن مسار الشجرة المستخرجة الأصلي يحتوي مسافات عربية ترفضها أدوات البناء، شُغّل البناء عبر bind mount قصير المسار هو `<kernel-src>` يشير إلى الشجرة الفعلية.

متغيرات البيئة والأمر الكامل كما في سكربت `build.sh` المحفوظ مع هذا التقرير:

```bash
export PATH=<llvm14-compat>:$PATH
export LD_LIBRARY_PATH=<tinfo5-lib>
export KCONFIG_NOSILENTUPDATE=1
make -j6 O=out ARCH=arm64 \
  CC=clang-14 HOSTCC=clang-14 HOSTCXX=clang++-14 \
  LD=ld.lld-14 LLVM=-14 \
  KSU_VERSION=30007 \
  KSU_VERSION_FULL=v3.0.0-sukisu-nova \
  Image
```

شرح المتغيرات: ‏`PATH` يضع روابط الأدوات `clang-14` و`clang++-14` و`ld.lld-14` في المقدمة؛ و`LD_LIBRARY_PATH` يوفر مكتبة التوافق `libtinfo5` المحلية التي يحتاجها Clang 14 على هذه البيئة؛ و`KCONFIG_NOSILENTUPDATE=1` يمنع تحديث الإعدادات الصامت أثناء البناء؛ و`LLVM=-14` يوجّه سكربتات Kbuild لاستخدام أدوات LLVM بالإصدار 14 بدل GNU binutils للربط. و`KSU_VERSION=30007` مع `KSU_VERSION_FULL=v3.0.0-sukisu-nova` هما نفس القيمتين الموثقتين لبناء SukiSU Nova، فلم تتغير واجهة إصدار المدير. واحتاجت البيئة أيضًا حزم نظام قياسية هي `libssl-dev` و`bc` و`flex` و`bison` و`pahole` و`cpio` (الأخيرة لازمة لتوليد `kheaders_data.tar.xz`، وغيابها أوقف بناءً واحدًا مبكرًا بخطأ 127 ثم عولج بتثبيتها وأعيد البناء التزايدي نفسه).

### 1.2 تغييرات ‏out/.config

التغييرات على الإعدادات محصورة في مجموعة SukiSU/SUSFS/KPM فقط، كما يثبت فرق الملف قبل الدمج وبعده. قبل الدمج كان ‏`CONFIG_KSU_HACK_ARM64_BRANCH_LINK=y` وكلٌّ من `CONFIG_KPM` و`CONFIG_KSU_SUSFS` غير مضبوطين. بعد الدمج و`olddefconfig` أصبحت القيم كالتالي: ‏`CONFIG_KPM=y`، و`CONFIG_KSU_SUSFS=y`، و`CONFIG_KSU_SUSFS_INLINE_HOOK=y`، و`CONFIG_KSU_SUSFS_SUS_PATH=y`، و`CONFIG_KSU_SUSFS_SUS_MOUNT=y`، و`CONFIG_KSU_SUSFS_SUS_KSTAT=y`، و`CONFIG_KSU_SUSFS_SPOOF_UNAME=y`، و`CONFIG_KSU_SUSFS_ENABLE_LOG=y`، و`CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y`، و`CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG=y`، و`CONFIG_KSU_SUSFS_OPEN_REDIRECT=y`، و`CONFIG_KSU_SUSFS_SUS_MAP=y`، و`CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER=y`. وأُزيل ضبط ‏`CONFIG_KSU_HACK_ARM64_BRANCH_LINK` لأنه يعتمد على ‏`!KSU_SUSFS` أصلًا في Kconfig فلا يجتمع مع SUSFS. وبقيت خيارات الأساس كما هي دون مساس: ‏`CONFIG_KSU=y` و`CONFIG_KSU_LSM_SECURITY_HOOKS=y` و`CONFIG_KSU_FEATURE_ADBROOT=y` و`CONFIG_KALLSYMS=y` و`CONFIG_KALLSYMS_ALL=y` (الأخيرتان شرط تشغيل KernelPatch)، وبقي ‏`CONFIG_SECURITY_SELINUX_DISABLE` غير مضبوط أي أن SELinux في وضع Enforcing.

ملف الإعدادات الكامل الحالي محفوظ في المستودع باسم `apollo-susfs-kpm.config`، ونسخة ما قبل الدمج محفوظة باسم `out.config.orig` للمقارنة. أما ملفات defconfig الخاصة بالشجرة (`apollo_defconfig` و`alioth_defconfig` ونسخ `*_stock-defconfig`) فلم تُعدّل؛ فالتفعيل تم في `out/.config` مباشرة ثم ثُبّت بـ`olddefconfig`، لأن البناء التزايدي المطلوب يعتمد على `out/` المحفوظ لا على إعادة توليد الإعدادات من defconfig.

### 1.3 أدلة سجل البناء

ظهر في سجل البناء الناجح أربعة أسطر مثبتة: ‏`SukiSU-Nova version: 30007 [v3.0.0-sukisu-nova]` و`SukiSU-Nova: using SUSFS_INLINE_HOOK` و`KPM is enabled` و`SUSFS_VERSION: v2.3.0`، ثم اكتمل الربط بأسطر ‏`LD vmlinux` و`OBJCOPY arch/arm64/boot/Image` ورمز خروج 0. وبعد اكتمال البناء قورن ‏`Module.symvers` الجديد بالأصلي قبل الدمج فكان عدد الرموز المشتركة 13353 رمزًا دون أي تغيير في CRC لأي منها، مع 4 رموز جديدة فقط؛ أي أن الدمج لم يكسر واجهة الرموز المصدرة للوحدات الخارجية، وهو ما يفسر سلامة الكاميرا والواي فاي بعد التفليش.

## 2) ما تم عمله داخل النواة لتشغيل المنظومة معًا

### 2.1 لماذا عُطّل ARM64 Branch Link واستُخدم SUSFS_INLINE_HOOK

خيار ‏`CONFIG_KSU_HACK_ARM64_BRANCH_LINK` هو أسلوب KernelSU الكلاسيكي لاعتراض syscalls عبر حقن فرع (branch) عند مداخل الدوال، لكنه في Kconfig مشروط بألا تكون SUSFS مفعّلة (`depends on !KSU_SUSFS`) لأنهما أسلوبان متنافسان لاعتراض نفس المسارات. أسلوب SUSFS البديل هو `SUSFS_INLINE_HOOK` الذي يدمج خطافات SUSFS مباشرة داخل دوال النواة نفسها (مثل مسارات open وstat وexec وmount) بدل حقن فروع خارجية، وهو الأسلوب الذي تتطلبه ميزات SUSFS كاملة مثل SUS_PATH وSUS_MOUNT وOPEN_REDIRECT لأنها تحتاج تعديل الوسائط داخل الدالة الأصلية لا مجرد اعتراض عند المدخل. لذلك عُطّل Branch Link وفُعّل INLINE_HOOK، وبذلك تعمل خطافات sucompat عبر مسار SUSFS الموثق بدل مسار الفرع القديم.

### 2.2 دمج SUSFS v2.3.0 وتكييفه مع 4.19.259

المصدر الأساسي هو شجرة ROOT252 (نفس مصدر المستودع القديم `kernel-4.19.259-IMMENSITY-X`، إصدار GitHub ‏`root252-4.19.259-2026-12-26`، وأصلها ‏`4.19.259.tar.gz` بهاش موثق). مرجع SUSFS المستخدم هو مستودع `fabiannabil1/susfs-4.19-nongki` ووثيقته `docs/PORTING.md`، ورقعته المطبقة هي ‏`patches/lge-sm8250-29902cf733dc/0002-susfs-v2.3.0-4.19.patch` المحفوظة في المستودع الجديد تحت `patches/`؛ ولم تُطبق رقعتا 0001 (الخاصة بربط symlink لشجرة LG) و0003 (الخاصة بـsetlocalversion لجهاز LG) لأنهما خاصتان بجهاز آخر. طُبقت رقعة 0002 بأداة `patch -p1` مع مراجعة يدوية لكل مواضع الرفض، لأن الرقعة موجهة أصلًا إلى 4.19.325 بينما شجرتنا 4.19.259، والوثيقة تحذر صراحة من الوثوق بالتطبيق الأعمى (fuzz) في هذا النقل. بلغ إجمالي تغيير الدمج 35 ملفًا بنحو 3909 أسطر مضافة و23 محذوفة، محفوظة في Git ككوميت واحد واضح على فرع `susfs-kpm/v2.3.0-apollo` هو ‏`105c8192046e`.

التعارضات التي حُلّت أثناء الدمج والبناء هي التالية بالتفصيل. أولًا، رُفض جزء من رقعة `fs/namespace.c` لأن الشجرة لا تحتوي `vfs_create_mount` (أسلوب 4.19 الخام)، فأُدخل تجاوز SUS_MOUNT يدويًا داخل `vfs_kern_mount()` مستخدمًا دالة التخصيص الموجودة أصلًا في الشجرة. ثانيًا، رُفض جزء من رقعة `fs/proc/task_mmu.c` لاختلاف توقيع `walk_page_range` في 4.19، فأُدخل فحص SUS_MAP قبل الاستدعاء بتوقيع الإصدار الحالي. ثالثًا، هبط كود spoof الخاص بـ`/proc/cmdline` بعد عبارة `return` داخل الدالة مع `#endif` زائد في نهاية الملف، فأُعيدت كتابة الملف بحيث يبدأ `cmdline_proc_show` بفحص الـspoof قبل أي إخراج. رابعًا، ظهر في البناء خطأ تجميعي واضح: ‏`implicit declaration of function 'filename_lookup'` في `fs/open.c` ثم في `fs/stat.c`، لأن الدالة `static` في `fs/namei.c` بنسخة 4.19.259 بينما خطافا SUSFS في faccessat وstatx يحتاجان استدعاءها بعد إعادة كتابة اسم الملف؛ فحُلّ ذلك بإزالة `static` عن تعريفها في `fs/namei.c` (دون تصديرها لأي وحدة، فلا أثر لها على Module.symvers) وإضافة تصريحها المركزي في `include/linux/namei.h` تحت `#ifdef CONFIG_KSU_SUSFS`، مع ملاحظة أن الدالة تفحص `IS_ERR` الناتج عن `getname_flags` داخليًا وتحرر الاسم في كل المسارات فلا تسرب ولا استخدام بعد التحرير. خامسًا، ظهر عند الربط خطأ ‏`undefined symbol: my_setprocattr` لأن رقعة SELinux الأصلية في SUSFS تفترض دوال `my_setprocattr` و`my_write_context` و`my_write_access` غير الموجودة في شجرة SukiSU هذه؛ فطُبّق حل التوثيق المرفق حرفيًا: أُزيلت كل إحالات هذه الدوال من `security/selinux/hooks.c` و`security/selinux/selinuxfs.c`، وأُبقي تسجيل callback القياسي `selinux_setprocattr` في جدول LSM، مع إبقاء مسار fake-status الذي يوفره كود SukiSU نفسه في ميزة `selinux_hide` (الدالتان `fake_status` و`initialize_fake_status` وعلَما التشغيل موجودة فعلًا في `drivers/kernelsu/feature/selinux_hide.c`). سادسًا، عُطّل تتبّع أنواع SELinux الاختياري في `drivers/kernelsu/selinux/sepolicy.c` لأن دالتي `susfs_add_sus_type` و`susfs_add_sus_avd_allowed_by_type` غير متوفرتين في هذا المزيج، وأُصلح خطأ تركيب ظهر بعد التعطيل (شرط `if` بلا جسم) بإضافة كتلة صريحة فارغة مع تعليق يشرح السبب. سابعًا، حُميت مراجع مرشح SUS_PATH بالـUID الاختياري في `pkg_observer.c` و`supercall.c` بفحص تعريف الأمر `CMD_SUSFS_SET_SUS_PATH_UID_FILTER` غير المتوفر في هذه النسخة، بينما بقي خيار PRIORITY_UID_FILTER المستقل مفعّلًا لأن دواله موجودة. ثامنًا، ووفقًا للتوثيق الملزم لم يُضف أي خيار Kconfig باسم TRY_UMOUNT لعدم وجوده؛ فخاصية auto_try_umount تُدار من userspace عبر ksud كما هو مصمم أصلًا.

### 2.3 تفعيل KPM داخل النواة وتعديل KSU_CAN_USE_KPM

جسر KPM في SukiSU Nova موجود أصلًا في الكود (`drivers/kernelsu/extension/kpm/`) لكنه محروس ببوابة إصدار في `drivers/kernelsu/kernel_compat.h` تشترط Linux 5.10 فأعلى لتعريف `KSU_CAN_USE_KPM`، وهو ما كان سيمنع تجميعه على 4.19 رغم أن كود الجسر نفسه يحتوي فروع توافق لما قبل 5.0 (منها معالجة `access_ok` القديمة). خُفّضت البوابة إلى 4.19 مع تعليق توضيحي في الملف نفسه، وفُعّل بعدها ‏`CONFIG_KPM=y` مع بقاء ‏`CONFIG_KALLSYMS_ALL=y`، فظهرت في السجل رسالة ‏`KPM is enabled` وتجمّع الجسر ضمن النواة. آلية الجسر كما يوثقها الـ fork: يستدعي SukiSU دالة النظام ‏`__arm64_sys_truncate` مباشرةً بسجلّات pt_regs مُصنّعة تحمل ماجيك بروتوكول عام (ليس مفتاحًا)، ويعترض KernelPatch نفس المدخل بخطاف inline خاص، وبذلك لا يتعارض الجسر مع ‏`SUSFS_INLINE_HOOK` لأن كلًّا منهما يعمل على مدخل مختلف ولا يتشاركان خطافًا واحدًا؛ وتتحقق الصلاحية طبقة SukiSU بفحصها المعتاد `manager_or_root` قبل أي استدعاء.

### 2.4 بناء kpimg وkptools وعمل باتش KernelPatch للصورة

الخطوة التي جعلت المدير يعترف بـKPM فعليًا هي حقن KernelPatch في صورة النواة، لأن الجسر وحده بلا محمّل KPM خلفه يرد بأمان ولا يُظهر حالة «Patched». بُنيت الأداتان من سورس مستودع `SukiSU_KernelPatch_patch` (الـ fork الخاص بـSukiSU من مشروع KernelPatch الأصلي) بالطريقة الموثقة في وثيقته `doc/en/build.md`: ‏`kpimg` عبر مترجم متقاطع bare-metal ‏`aarch64-linux-gnu-gcc` مع إضافة ‎`-fno-stack-protector -fno-pic -fno-pie -mcmodel=small`‎ لنسختنا المحلية من Makefile لأن مترجم أوبونتو كان ينتج رموز GOT وحماية مكدس يرفضها رابط kpimg، و`kptools` عبر Makefile الخاص به في `tools/`. ثم نُفّذ الباتش على صورة النواة المبنية بالأمر الرسمي:

```bash
kptools -p -k kpimg -s <superkey> -i Image -o Image.patched
```

وجدت الأداة كل الرموز المطلوبة في صورتنا (منها `kallsyms_lookup_name` و`memblock_alloc_try_nid` و`paging_init` و`copy_process` و`avc_denied` و`slow_avc_audit`) وانتهت برسالة ‏`patch done`، وتحذير CFI الوحيد الظاهر لا ينطبق على 4.19.259 لخلوّها من CFI. وبعدها تحققنا من الناتج بأمر ‏`kptools -l -i Image.patched` فأظهر ‏`patched=true` وإصدار kpimg ‏`0xe00` بتهيئة ‏`android,release`، ثم وُضعت الصورة المخترقة في الحزمة مكان `kernels/miui/Image` فقط. والتحقق النهائي جاء من الجهاز نفسه: بعد التفليش أكّد المالك أن المدير لم يعد يُظهر «Kernel not Patched» وأن KPM يعمل.

### 2.5 الـ Superkey المستخدم وكيفية تغييره

الـ superkey الخاص بهذه الحزمة وُلّد عشوائيًا وقت الباتش (48 حرفًا سداسيًا عشريًا) وقيمته موثقة هنا وفي ملف `superkey.txt` المرفق بالمستودع:

`dba75657174b7e078d4ab35b2064148f0a310196003063b9`

هذا المفتاح يحمي أمر KernelPatch الـ super فقط (تنفيذ `truncate <superkey> ...` من شل على الجهاز)، أما جسر KPM بين مدير SukiSU وKernelPatch فلا يستخدمه كما وُثّق في القسم السابق، وسلسلة `su` تعمل أيضًا لأي UID منحه المدير صلاحية الروت في الأوامر غير الحساسة. لتغييره لاحقًا دون إعادة بناء النواة: من داخل مدير SukiSU على الجهاز إن توفر خيار التغيير، أو دون اتصال بأمر ‏`kptools -r -i Image -s <new-superkey> -o Image.new` ثم استبدال الصورة في الحزمة وإعادة التفليش. تنبيه مقصود: هذا المفتاح منشور الآن داخل مستودع عام؛ فمن يقرأ المستودع يملك مفتاح أمر الـ super على أي جهاز يُفلش بهذه الحزمة، لذا غيّره فور التفليش بأمر الاستبدال أعلاه إن أردت خصوصية كاملة، ولا تشارك مفتاحك الجديد مع أحد.

### 2.6 حالة SELinux وNyaZygisk والكاميرا والواي فاي

بقي SELinux في وضع Enforcing لأن خيار تعطيله غير مضبوط ولم يُمس أي إعداد له، وبقيت خطافات LSM الخاصة بـSukiSU مفعّلة، وبقي ADB Root مفعّلًا كما في شجرة ROOT252. أما NyaZygisk فهو وحدة userspace تُحمّل عبر آلية الوحدات ولا علاقة لتفعيلها بإعدادات النواة هنا، ولم تُعدّل أي ملفات خاصة بها؛ وحالة عملها على الجهاز بعد التفليش مؤكدة من مالك الجهاز ضمن قائمة الاختبار. والكاميرا والواي فاي تعملان على الجهاز بعد التفليش، وهو متسق مع فحص ABI الذي أظهر صفر تغيير في CRC الرموز المصدرة المشتركة بين نواة ROOT252 الأصلية ونواة هذا الدمج، ومع كون تغييرات الدمج محصورة في مسارات VFS وSELinux الاختيارية وSukiSU دون أي تعديل على تعريفات الكاميرا (CAMSS/ISP) أو وحدة الواي فاي (qcacld).

## 3) المخرجات والهاشات

الحزمة الأولى غير المخترقة (للتوثيق فقط، لا تُفلش إن أردت KPM): ‏`IMMENSITY-X-APOLLO-SukiSU-Nova-v3.0.0-4.19.259-ROOT252-SUSFS-v2.3.0-KPM.zip` بهاش SHA-256 ‏`25b980b519d091b7c049f738a0969a1a3374ff8e10cfa63e7d1862bbfb1be7fb`. الحزمة النهائية المخترقة بـKernelPatch والتي اشتغلت على الجهاز: ‏`IMMENSITY-X-APOLLO-SukiSU-Nova-v3.0.0-4.19.259-ROOT252-SUSFS-v2.3.0-KPM-Patched.zip` بهاش SHA-256 ‏`8f70d7e11599d097d4d3690e63a1d2b3f4d419c09c2e3cae094509aa7ffdfb71`. صورة النواة قبل الباتش هاشها ‏`ee71f822df8e1538b14740d230154d141425fc67aaa184c3d9517f05d84912bd`، والصورة المخترقة داخل الحزمة النهائية هاشها ‏`112f975370c7df6372e1ecdb227d316f25641327ee9a0ba751f961a6d7905eb2`، وملف vmlinux هاشه ‏`c057fb2284f7dffa1cc1a97e0f3aace72b824746d172109b18cc72b673c6a559`. التغليف اعتمد قالب AnyKernel3 الخاص بـROOT252 مع استبدال `kernels/miui/Image` فقط؛ حمولتا AOSP وAOSPA داخل الحزمة ما زالتا صورتين سابقتين غير مدمجتين، لذا تُفلش الحزمة على روم مبني على MIUI. أرشيف `out/` الكامل (728MB) مرفوع كأصل في Release المستودع الجديد حتى يمكن استعادته وإكمال البناء التزايدي مباشرة دون إعادة دمج SUSFS أو KPM من الصفر.

## 4) إعادة البناء التزايدي من المستودع الجديد

استعِد مجلد `out/` من أصل الـRelease المرفق بفك ضغط ‏`out.tar.gz` داخل جذر الشجرة، ثم ضع ملف الإعدادات المحفوظ في `out/.config` (أو قارنه بملف `out.config.orig` للتحقق)، وثبّت الحزم النظامية اللازمة (‏`libssl-dev bc flex bison pahole cpio` و`libtinfo5` إن احتاجها Clang 14 على بيئتك)، وجهّز أدوات Clang/LLVM 14.0.6 في مجلد وعرّف مساره في `PATH` كما في قسم 1.1، ثم شغّل أمر البناء نفسه الوارد هناك تمامًا دون أي تنظيف. ستجد سكربت `build.sh` جاهزًا في جذر المستودع يلخص البيئة والأمر. إن أردت إعادة باتش KernelPatch على صورة جديدة فابنِ الأداتين من مجلد `kernelpatch/` المرفق (فيه سورس الـ fork المستخدم) باتباع قسم 2.4، ثم نفّذ أمر `kptools -p` نفسه بمفتاحك الخاص. تجنّب المسافات في مسار الشجرة أثناء البناء، وعند الحاجة استخدم bind mount قصير المسار كما وُثّق في قسم 1.1.

## 5) تحديث 2026-12-28: استبدال كامل بالبناء الأخير المثبت على الجهاز (SELinuxFix2)

بطلب المالك، استُبدل كل ما سبق رفعه في هذا المستودع (السورس والريليز) بآخر بناء تزايدي ناجح، وهو البناء الذي فُلّش بنجاح على جهاز Apollo وأقلع وعملت فيه SUSFS وKPM وADB root وخطافات LSM وSELinux Enforcing وNyaZygisk والكاميرا والواي فاي. لا توجد أي أصول أو نسخ قديمة متبقية في الريليز؛ البناء الحالي هو النسخة الوحيدة المعروضة.

التغييرات الإضافية فوق دمج SUSFS+KPM الأصلي (كوميت ‏`105c8192046e`):

1. إصلاح فجوة context/access ‏(كوميت ‏`8759bc41a0e7`): تشغيل خطف fops الخاص بـSukiSU لدالة ‏`selinux_transaction_write` في بناء SUSFS أيضًا، لأن رقعة SUSFS الأصلية تفترض دوال ‏`my_write_context`/`my_write_access` غير المعرفة في هذه الشجرة. التفاصيل في ‏`SELINUX-FIX-REPORT.md`.
2. إكمال بقية أسطح إخفاء SELinux ‏(كوميت ‏`1641d3a9f202`): زرع نوع ‏`su` في قوائم التتبع، توسيع خطف المعاملات لعقد ‏create/relabel/user/member، خطف مخصص لعقدة ‏validatetrans، تزوير الـssid المصدر في سجلات AVC ‏(`security/selinux/avc.c`)، وتفعيل مفتاح تزوير AVC الخاص بـSUSFS افتراضيًا ‏(`fs/susfs.c`، ‏`DEFINE_STATIC_KEY_TRUE`). التفاصيل في ‏`SELINUX-COMPLETION-APPENDIX.md`، والتدقيق الشامل في ‏`SELINUX-AUDIT-2026-12-28.md`.

هاشات البناء الحالي (للتحقق قبل التفليش):

- الحزمة النهائية: ‏`IMMENSITY-X-APOLLO-SukiSU-Nova-v3.0.0-4.19.259-ROOT252-SUSFS-v2.3.0-KPM-Patched-SELinuxFix2.zip` — SHA-256 ‏`a62252a8db6010028c66315d8a956f9158464c57645b33a0c69f888522f2bb0b` (أُعيد تغليف الحزمة بعد تحديث BUILD_INFO داخلها؛ صورة النواة نفسها دون تغيير).
- الصورة قبل الباتش: ‏`7827a5551d41c848140531b3e912e64f7931565818dbe5f3c9a786dd2fabc43f`
- الصورة المخترقة بـKernelPatch داخل الحزمة: ‏`acbc8a51205b9df40ce53477cfcfadbc1b173e781d8dd8780c04143e59ecd880`
- ‏`vmlinux`: ‏`2763cd404951ea6df408c800477314a0291aa86619a83e0804fe3e3131b932b4`

الـ superkey لم يتغير وهو موثق في قسم 2.5 أعلاه وفي ‏`superkey.txt`. أعد بناء ‏`out.tar.gz` من مجلد ‏`out/` الحالي المرافق لهذا البناء تحديدًا، حتى يمكن استعادته وإكمال البناء التزايدي بنفس الإعدادات دون إعادة دمج SUSFS أو KPM.
