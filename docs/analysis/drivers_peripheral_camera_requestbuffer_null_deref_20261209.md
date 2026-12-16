# Candidate: OpenHarmony Camera HAL C 接口 `RequestBuffer` 忽略失败返回，必然空指针解引用

Status: `candidate` → **第 34 条（2026-12-16 立）**：等价 ASan 复现已归档（`tools/harness/repro/camera_reqbuf/build.sh`，trigger=ASan SEGV 0x0 READ / control=returned 0）；分支：v4.1/v5.0/v5.1/v6.0/v7.0/master 六分支同形在位。

## 一、缺陷

`drivers_peripheral` `camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp`，函数 `BufferProducerRequestBuffer`（30–69 行）。

```cpp
int BufferProducerRequestBuffer(GraphicBufferCIF* buffer)
{
    if (buffer == nullptr) {
        return -1;
    }

    OHOS::sptr<OHOS::SurfaceBuffer> sb = nullptr;                        /* 36：出参初值 NULL */
    int fence = 0;
    ...
    OHOS::SurfaceError ret = producer->RequestBuffer(sb, fence, requestConfig);   /* 50：失败时不填充 sb */
    BufferHandle* handle = sb->GetBufferHandle();                        /* 51：直接解引用 */
    if (handle == nullptr) {
        return -1;
    }
    ...
}
```

第 50 行拿到了返回码 `ret`，第 51 行**没有看它**就解引用 `sb`。`RequestBuffer` 失败时 `sb` 仍是第 36 行写入的
`nullptr`，`sptr::operator->()` 直接返回 `ptr_`（即 `nullptr`），`nullptr->GetBufferHandle()` 是一次必然的
空指针解引用。第 68 行才把 `ret` 返回给调用方——那时进程已经崩了。

## 二、失败路径确实不填充出参（上游实现已核）

`graphic_graphic_2d` `frameworks/surface/src/producer_surface.cpp`：

```cpp
GSError ProducerSurface::RequestBuffer(sptr<SurfaceBuffer> &buffer, sptr<SyncFence> &fence,
    BufferRequestConfig &config)
{
    IBufferProducer::RequestBufferReturnValue retval;
    sptr<BufferExtraData> bedataimpl = new BufferExtraDataImpl;
    GSError ret = producer_->RequestBuffer(config, bedataimpl, retval);
    if (ret != GSERROR_OK) {
        if (ret == GSERROR_NO_CONSUMER) {
            CleanCache();
        }
        BLOGND("RequestBuffer Producer report %{public}s", GSErrorStr(ret).c_str());
        return ret;                       /* ← 直接返回，`buffer` 未被写过 */
    }
    ...
    buffer = retval.buffer;
    fence = retval.fence;
    ...
}
```

`int32_t& fence` 的那个重载同理：

```cpp
GSError ProducerSurface::RequestBuffer(sptr<SurfaceBuffer> &buffer, int32_t &fence,
    BufferRequestConfig &config)
{
    sptr<SyncFence> syncFence = SyncFence::INVALID_FENCE;
    auto ret = RequestBuffer(buffer, syncFence, config);
    if (ret != GSERROR_OK) {
        fence = -1;
        return ret;                       /* ← 同样不动 `buffer` */
    }
    ...
}
```

**结论**：只要 `RequestBuffer` 返回非 `GSERROR_OK`，调用方传进来的 `sb` 就保持 `nullptr`。头文件里的
`SurfaceError` 枚举把 `SURFACE_ERROR_NO_BUFFER` 单列为一个值，说明"没拿到空闲 buffer"是设计内的正常分支，
不是异常。

## 三、这不是罕见分支，而是稳态

`NO_BUFFER` 的含义是 producer 的 free list 为空。相机数据流里 consumer（camera service / 显示合成）没把
buffer 还回来之前，free list 本来就是空的——这是视频管线最常见的稳态，不是故障。

同仓库两处 C++ 路径的写法可以互证：

| 位置 | 对 `NO_BUFFER` 的处理 |
|---|---|
| `camera/vdi_base/v4l2/src/stream_operator/stream_tunnel/standard/stream_tunnel.cpp:75-86` | 用 `do{...}while(!stop_ && sfError == SURFACE_ERROR_NO_BUFFER)` **循环重试**，直到拿到 buffer |
| `distributed_camera/hdi_service/src/dstream_operator/dcamera_stream.cpp:208-218` | 先判 `surfaceError == SURFACE_ERROR_NO_BUFFER` → 返回 `EXCEED_MAX_NUMBER`；再判 `surfaceError != SURFACE_ERROR_OK \|\| surfaceBuffer == nullptr` |

`dcamera_stream.cpp` 的第 214 行是关键旁证：作者在检查完 `surfaceError` 之后**还要再判一次
`surfaceBuffer == nullptr`**，说明出参可能为空这件事在仓库内是被承认的。

而 `buffer_producer_wrapper.cpp` 两个都不判。

## 四、可达链

```
BufferProducerRequestBuffer                       buffer_producer_wrapper.cpp:30
  ↑ 注册为 C 接口表项
BufferProducerCIF.producer.RequestBuffer          stream_operator.cpp:52 / 96 / 192
  ↑ 打包进 StreamInfoCIF
StreamOperatorCIF::CreateStreams / CreateStream    camera/hal_c/include/stream_operator_c_if.h:49
  ↑
camera_host 的 C 侧（vendor / OEM camera HAL 实现）
```

`camera/hal_c/include/camera_types_c_if.h:211-228` 定义：

```c
typedef struct BufferProducerCIF {
    int (*RequestBuffer)(GraphicBufferCIF* buffer);   /* 212 */
    ...
} BufferProducerCIF;

typedef struct StreamInfoCIF {
    ...
    BufferProducerCIF producer;                       /* 228 */
    ...
} StreamInfoCIF;
```

`hdi_cif` 这一层存在的目的就是把 C++ 的 `OHOS::Surface` 包成纯 C 函数指针表交给 C 侧 HAL。**任何通过这份
CIF 取帧的相机 HAL，在第一次 free list 为空的时刻就会打到这一行。** 崩溃发生在 camera provider 进程内
（HAL C 层与 `hdi_cif` 同进程），表现为 SIGSEGV，缓冲好的帧全部丢失，相机服务重启。

## 五、同仓库兄弟实现的对照（本族第三个）

这已经是同一类"出参 / 返回码没兜住"的第三个实例：

| # | 位置 | 形态 |
|---|---|---|
| 1 | `dsoftbus/core/authentication/src/auth_session_json.c:1961` | 压缩开关写入后未参与校验 |
| 2 | `drivers_hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c:1699` | 一级指针按值传出参，调用方仍为 NULL |
| 3 | `drivers_peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c:1265` | 一级指针按值传出参，调用方仍为 NULL |
| 4 | **本单** | 出参在失败路径不填充，返回码未参与判断 |

## 六、修复建议

最小改动（与 `dcamera_stream.cpp:208-218` 对齐）：

```cpp
OHOS::SurfaceError ret = producer->RequestBuffer(sb, fence, requestConfig);
if (ret != OHOS::SURFACE_ERROR_OK || sb == nullptr) {
    return -1;
}
BufferHandle* handle = sb->GetBufferHandle();
```

附带一处泄漏：同一函数第 52-54 行 `handle == nullptr` 早退时，第 50 行已经成功 take 到的 `sb` 没进
`g_surfaceBufferMap`（第 67 行才插入），这个 buffer 既没还回 producer 也没记在表里，
`BufferProducerCancelBuffer` / `BufferProducerFlushBuffer` 都找不到它——一次永久性的 buffer 泄漏。
修完主问题时这处应一并返回错误而非静默丢弃。

## 七、核查记录

- 本地树：`D:/cve_data/oh_drivers_peripheral`（drivers_peripheral，`OpenHarmony-5.0` 时期快照）
- 上游核验：`https://gitee.com/openharmony/drivers_peripheral/raw/master/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp`
  —— 2026-12-09 拉取，文件内容与本地树**逐字一致**，缺陷仍在。
- `producer_surface.cpp` 引文来自 `graphic_graphic_2d` / `graphic_graphic_surface` 的同名实现（两个镜像内容一致），
  失败路径 `return ret` 在 `buffer = retval.buffer;` 之前。
- 未做：真机或 QEMU 上跑相机取帧复现；未向 OpenHarmony 提交 issue / PR。
