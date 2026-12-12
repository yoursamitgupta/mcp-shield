"""
INT8 ONNX Export & Dynamic Quantization Pipeline for System-1 Edge Models.
"""

import torch
from onnxruntime.quantization import QuantType, quantize_dynamic


def export_to_onnx(
    model: torch.nn.Module,
    tokenizer,
    output_path: str = "model.onnx",
    quantized_path: str = "model_int8.onnx",
) -> None:
    dummy_input = tokenizer("Sample input text for shape tracing", return_tensors="pt")

    torch.onnx.export(
        model,
        (dummy_input["input_ids"], dummy_input["attention_mask"]),
        output_path,
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={
            "input_ids": {0: "batch_size", 1: "sequence_length"},
            "attention_mask": {0: "batch_size", 1: "sequence_length"},
            "logits": {0: "batch_size"},
        },
        opset_version=17,
    )

    quantize_dynamic(
        model_input=output_path,
        model_output=quantized_path,
        weight_type=QuantType.QUInt8,
    )
    print(f"Model successfully exported to {quantized_path}")
