# 工单 02/43：bt_service_dereg_server_observer_null_deref

## 漏洞名称
foundation/communication/bluetooth_service bluetooth_service 系统进程的 socket 服务端 DEREGISTER_SERVER_OBSERVER 分发链存在无权限要求的空指针解引用：stub 层对 parcel 中的 observer 远端对象不做判空即转发，server 层直接解引用 AsObject()。任意可达蓝牙 socket SA 的应用可造成系统服务进程 SIGSEGV（新识别的安全缺陷候选，未经外部确认）。（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/communication/bluetooth_service
影响分支：master, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/bt_service_dereg_server_observer_null_deref/case.json）

## 二、漏洞影响
严重程度：High（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：任意应用经 SAMGR 取蓝牙 socket SA 代理发送省略 observer 远端对象的 DEREGISTER_SERVER_OBSERVER Parcel（无权限要求），系统服务进程 SIGSEGV——应用可达的系统服务崩溃（与已提交 OHSA26-092953990 IPC 案、hiappevent 工单同族）

任意应用 → SAMGR 取 BluetoothSocket SA 代理 → SendRequest(DEREGISTER_SERVER_OBSERVER, 正确 token + 无 observer 对象) → 权限检查通过（nullptr） → iface_cast(null) → DeregisterServerObserver → observer->AsObject() SIGSEGV → 蓝牙系统服务进程崩溃（拒绝服务）。服务端 DEREGISTER_CLIENT_OBSERVER 分发实现为空操作（stub 直接回 BT_NO_ERROR 不读 Parcel），故仅 Server 侧这一条可走。

## 三、漏洞技术细节
bluetooth_service 系统进程的 socket 服务端 DEREGISTER_SERVER_OBSERVER 分发链存在无权限要求的空指针解引用：stub 层对 parcel 中的 observer 远端对象不做判空即转发，server 层直接解引用 AsObject()。任意可达蓝牙 socket SA 的应用可造成系统服务进程 SIGSEGV（新识别的安全缺陷候选，未经外部确认）。

应用取得蓝牙 socket SA 代理（SAMGR 可达）；发送 DEREGISTER_SERVER_OBSERVER（code=2）请求：Parcel 携带正确接口 token（ohos.ipc.IBluetoothSocket）、省略 observer 远端对象。无权限要求（stub 权限项 nullptr），对照 CONNECT/LISTEN 均要求双权限。

源码定位：foundation/communication/bluetooth_service/services/bluetooth/ipc/src/bluetooth_socket_stub.cpp:38（无权限注册）；foundation/communication/bluetooth_service/services/bluetooth/ipc/src/bluetooth_socket_stub.cpp:121-127（Inner 无判空转发）；foundation/communication/bluetooth_service/services/bluetooth/server/src/bluetooth_socket_server.cpp:52-55（AsObject() 解引用点）；tools/harness/repro/bt_service/evidence/（复跑全套）；tools/validation_cases/{run_bt_dereg.sh, bt_server_dereg_null.cpp}（一键复现入口）

OPEN_CANDIDATES_LEDGER #19 的判定修正落地成案：台账 2026-10-17 记『键名手误疑似掩盖 master 入口』——本轮分支核验证实手误仅存在于 v4.1-v6.0 旧式 map（二次赋值 DEREGISTER_SERVER_OBSERVER），master/v7.0 已重构为 STUB_FUNC 正确映射且 Inner 无判空 → 缺陷在 master/v7.0 当前可达（真库复现佐证）。台账遗留事项随本案关闭。与 ipc_cj_array_null_validation（OHSA26-092953990）、hiappevent_ffi_watcher_null_filter 同族（应用可达的系统服务 SIGSEGV）。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

wsl: cd tools/validation_cases && bash run_bt_dereg.sh /home/beichen/oh /home/beichen/oh/out/x86_64_virt <evidence_dir>（一键：编译官方参数 PoC → 真库 OnRemoteRequest → gdb 捕获 → llvm-symbolizer 归因；2026-12-21 复跑 run_exit=139）

运行证据：
{
 "archived": true,
 "attempted": true,
 "result": "TRIGGERED",
 "evidence": "tools/harness/repro/bt_service/evidence/{run,gdb,build}.log",
 "build": "官方完整树 ninja 产物（libbluetooth_server.z.so 零源码改动，x86_64_virt）；PoC 编译复用官方 bluetooth_socket_server.o 的 clang 参数与 musl sysroot",
 "observed": "exit 139（SIGSEGV）；FAULT_PC 符号化：OHOS::Bluetooth::BluetoothSocketServer::DeregisterServerObserver(...) @ bluetooth_socket_server.cpp:54:51（非虚拟 thunk 同址）；崩溃 PC 落在真实 libbluetooth_server.z.so 段内（mapped-segment 归因，非 PoC 自身段）。",
 "conclusion": "系统服务进程内空指针解引用被真库级复现（同 ipc/hiappevent 已提交工单的验证配方）。"
}

对照结果：对照模式：同请求携带合法 observer 远端对象时 RegisterClientObserverInner 路径判空正常返回（同文件 L145 修复模式对照）；空操作键 DEREGISTER_CLIENT_OBSERVER（stub 直接回 BT_NO_ERROR）构成不可触发对照
边界声明（如实）：新识别安全缺陷候选（未经外部确认，无 CVE/工单受理）；；PoC 以进程内直连 OnRemoteRequest 驱动（官方树构建产物 + 官方编译参数），非经 SAMGR 跨进程全链路——攻击链中 SAMGR 取代理段为既有架构事实，未逐跳复现；；真库为 x86_64_virt 构建口径（非目标设备 arch）。

## 五、修复及缓解措施建议
回移双守卫（patch.diff 对 master/v7.0 形态 git apply --check 通过）：DeregisterServerObserverInner 补 CHECK_AND_RETURN_LOG_RET(observer != nullptr, ERR_INVALID_VALUE)（参照同文件 RegisterClientObserverInner 模式）；BluetoothSocketServer::DeregisterServerObserver 补 CHECK_AND_RETURN_LOG 判空。另建议对 v4.1-v6.0 回移键名修正（DEREGISTER_SERVER_OBSERVER 二次赋值改 DEREGISTER_CLIENT_OBSERVER，见 D:/cve_data/gitee_master_dereg_server_observer_null_fix.diff）。

补丁：cases/bt_service_dereg_server_observer_null_deref/patch.diff（对 OpenHarmony 树 git apply --check 通过）
