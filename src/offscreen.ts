import { predictWithOnnx, warmupOnnxModel } from './engine/onnxClassifier';

void warmupOnnxModel();

interface OffscreenInferenceRequest {
  type: 'RUN_ONNX_INFERENCE';
  url?: string;
}

chrome.runtime.onMessage.addListener(
  (message: OffscreenInferenceRequest, _sender, sendResponse) => {
    if (!message || message.type !== 'RUN_ONNX_INFERENCE' || !message.url) {
      return false;
    }

    const targetUrl = message.url;
    (async () => {
      try {
        const prediction = await predictWithOnnx(targetUrl);
        if (prediction) {
          sendResponse({
            ok: true,
            prediction: {
              ...prediction,
              usingRealOnnx: true,
            },
          });
        } else {
          sendResponse({ ok: false, prediction: null });
        }
      } catch (err) {
        console.warn('[TANet v2 Offscreen] ONNX inference error:', err);
        sendResponse({ ok: false, prediction: null });
      }
    })();

    return true;
  }
);
