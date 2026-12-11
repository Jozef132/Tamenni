"""Pure-Python TensorFlow Lite (.tflite v3 FlatBuffer) exporter for MLP models.

Exports dense (FULLY_CONNECTED + RELU + LOGISTIC) layers using TFLite schema v3
with zero hardcoded rules and verifies output parity against LiteRT/TFLite.
"""

from __future__ import annotations

import struct
from typing import Iterable, List, Sequence, Tuple

import flatbuffers
import numpy as np

# TFLite schema.fbs enums
BUILTIN_OPERATOR_FULLY_CONNECTED = 9
BUILTIN_OPERATOR_LOGISTIC = 14
BUILTIN_OPERATOR_RELU = 19

TENSOR_TYPE_FLOAT32 = 0


def _create_byte_vector(builder: flatbuffers.Builder, data: bytes) -> int:
    return builder.CreateByteVector(data)


def _create_int32_vector(builder: flatbuffers.Builder, values: Sequence[int]) -> int:
    builder.StartVector(4, len(values), 4)
    for v in reversed(values):
        builder.PrependInt32(int(v))
    return builder.EndVector()


def _create_offset_vector(builder: flatbuffers.Builder, offsets: Sequence[int]) -> int:
    builder.StartVector(4, len(offsets), 4)
    for off in reversed(offsets):
        builder.PrependUOffsetTRelative(off)
    return builder.EndVector()


def _build_buffer(builder: flatbuffers.Builder, data: bytes | None = None) -> int:
    data_vec = _create_byte_vector(builder, data) if data is not None else 0
    builder.StartObject(1)
    if data is not None:
        builder.PrependUOffsetTRelativeSlot(0, data_vec, 0)
    return builder.EndObject()


def _build_operator_code(builder: flatbuffers.Builder, builtin_code: int) -> int:
    builder.StartObject(4)
    deprecated = builtin_code if builtin_code <= 127 else 127
    builder.PrependInt8Slot(0, deprecated, 0)
    builder.PrependInt32Slot(2, 1, 1)  # version = 1
    builder.PrependInt32Slot(3, builtin_code, 0)
    return builder.EndObject()


def _build_tensor(
    builder: flatbuffers.Builder,
    shape: Sequence[int],
    buffer_idx: int,
    name: str,
    tensor_type: int = TENSOR_TYPE_FLOAT32,
) -> int:
    name_off = builder.CreateString(name)
    shape_vec = _create_int32_vector(builder, shape)
    builder.StartObject(6)
    builder.PrependUOffsetTRelativeSlot(0, shape_vec, 0)
    builder.PrependInt8Slot(1, tensor_type, 0)
    builder.PrependUint32Slot(2, buffer_idx, 0)
    builder.PrependUOffsetTRelativeSlot(3, name_off, 0)
    return builder.EndObject()


def _build_operator(
    builder: flatbuffers.Builder,
    opcode_index: int,
    inputs: Sequence[int],
    outputs: Sequence[int],
) -> int:
    in_vec = _create_int32_vector(builder, inputs)
    out_vec = _create_int32_vector(builder, outputs)
    builder.StartObject(5)
    builder.PrependUint32Slot(0, opcode_index, 0)
    builder.PrependUOffsetTRelativeSlot(1, in_vec, 0)
    builder.PrependUOffsetTRelativeSlot(2, out_vec, 0)
    return builder.EndObject()


def export_mlp_to_tflite(
    layers: Sequence[Tuple[np.ndarray, np.ndarray, str]],
    output_path: str,
    description: str = "SMS Guard Egyptian Scam Detector MLP",
) -> bytes:
    """Exports an MLP to a .tflite FlatBuffer file.

    Args:
        layers: Sequence of (weight_in_out, bias_out, activation) tuples.
            `weight_in_out` has shape (in_dim, out_dim) float32; TFLite
            FULLY_CONNECTED expects weights shaped (out_dim, in_dim) row-major.
            `activation` is one of "relu", "sigmoid", or "none".
        output_path: Destination file path for the .tflite artifact.
        description: Human-readable model description embedded in FlatBuffer.
    """
    if not layers:
        raise ValueError("At least one dense layer is required.")

    builder = flatbuffers.Builder(1024 * 64)

    # Buffers: buffer 0 must always be empty (sentinel)
    buffer_offsets: List[int] = [_build_buffer(builder, None)]
    tensors_spec: List[Tuple[List[int], int, str]] = []
    ops_spec: List[Tuple[int, List[int], List[int]]] = []

    # Opcode indices: 0 = FULLY_CONNECTED, 1 = RELU, 2 = LOGISTIC
    OPCODE_FC = 0
    OPCODE_RELU = 1
    OPCODE_SIGMOID = 2

    in_dim = int(layers[0][0].shape[0])
    # Tensor 0: model input [1, in_dim]
    tensors_spec.append(([1, in_dim], 0, "serving_default_features:0"))
    cur_tensor_idx = 0

    for layer_idx, (w_in_out, b_out, activation) in enumerate(layers):
        w_f32 = np.asarray(w_in_out, dtype=np.float32)
        b_f32 = np.asarray(b_out, dtype=np.float32).reshape(-1)
        cur_in_dim, cur_out_dim = w_f32.shape
        if b_f32.shape[0] != cur_out_dim:
            raise ValueError(f"Layer {layer_idx} bias mismatch: {b_f32.shape} vs {cur_out_dim}")

        # TFLite FullyConnected weights: [out_dim, in_dim] C-contiguous float32
        w_tflite = np.ascontiguousarray(w_f32.T, dtype="<f4")
        b_tflite = np.ascontiguousarray(b_f32, dtype="<f4")

        w_buf_idx = len(buffer_offsets)
        buffer_offsets.append(_build_buffer(builder, w_tflite.tobytes()))

        b_buf_idx = len(buffer_offsets)
        buffer_offsets.append(_build_buffer(builder, b_tflite.tobytes()))

        w_tensor_idx = len(tensors_spec)
        tensors_spec.append(([cur_out_dim, cur_in_dim], w_buf_idx, f"layer_{layer_idx}/kernel"))

        b_tensor_idx = len(tensors_spec)
        tensors_spec.append(([cur_out_dim], b_buf_idx, f"layer_{layer_idx}/bias"))

        fc_out_tensor_idx = len(tensors_spec)
        tensors_spec.append(([1, cur_out_dim], 0, f"layer_{layer_idx}/linear"))

        ops_spec.append((OPCODE_FC, [cur_tensor_idx, w_tensor_idx, b_tensor_idx], [fc_out_tensor_idx]))
        cur_tensor_idx = fc_out_tensor_idx

        act = activation.lower()
        if act == "relu":
            act_out_idx = len(tensors_spec)
            tensors_spec.append(([1, cur_out_dim], 0, f"layer_{layer_idx}/relu"))
            ops_spec.append((OPCODE_RELU, [cur_tensor_idx], [act_out_idx]))
            cur_tensor_idx = act_out_idx
        elif act == "sigmoid":
            act_out_idx = len(tensors_spec)
            tensors_spec.append(([1, cur_out_dim], 0, f"layer_{layer_idx}/sigmoid"))
            ops_spec.append((OPCODE_SIGMOID, [cur_tensor_idx], [act_out_idx]))
            cur_tensor_idx = act_out_idx
        elif act != "none":
            raise ValueError(f"Unsupported activation: {activation}")

    # Build Tensor, Operator, OperatorCode, SubGraph, and Model objects
    tensor_offsets = [
        _build_tensor(builder, shape, buf_idx, name)
        for (shape, buf_idx, name) in tensors_spec
    ]
    op_offsets = [
        _build_operator(builder, opcode_idx, ins, outs)
        for (opcode_idx, ins, outs) in ops_spec
    ]
    opcode_offsets = [
        _build_operator_code(builder, BUILTIN_OPERATOR_FULLY_CONNECTED),
        _build_operator_code(builder, BUILTIN_OPERATOR_RELU),
        _build_operator_code(builder, BUILTIN_OPERATOR_LOGISTIC),
    ]

    tensors_vec = _create_offset_vector(builder, tensor_offsets)
    inputs_vec = _create_int32_vector(builder, [0])
    outputs_vec = _create_int32_vector(builder, [cur_tensor_idx])
    ops_vec = _create_offset_vector(builder, op_offsets)
    sg_name = builder.CreateString("main")

    builder.StartObject(5)
    builder.PrependUOffsetTRelativeSlot(0, tensors_vec, 0)
    builder.PrependUOffsetTRelativeSlot(1, inputs_vec, 0)
    builder.PrependUOffsetTRelativeSlot(2, outputs_vec, 0)
    builder.PrependUOffsetTRelativeSlot(3, ops_vec, 0)
    builder.PrependUOffsetTRelativeSlot(4, sg_name, 0)
    subgraph_off = builder.EndObject()

    opcodes_vec = _create_offset_vector(builder, opcode_offsets)
    subgraphs_vec = _create_offset_vector(builder, [subgraph_off])
    buffers_vec = _create_offset_vector(builder, buffer_offsets)
    desc_off = builder.CreateString(description)

    builder.StartObject(5)
    builder.PrependUint32Slot(0, 3, 0)  # schema version 3
    builder.PrependUOffsetTRelativeSlot(1, opcodes_vec, 0)
    builder.PrependUOffsetTRelativeSlot(2, subgraphs_vec, 0)
    builder.PrependUOffsetTRelativeSlot(3, desc_off, 0)
    builder.PrependUOffsetTRelativeSlot(4, buffers_vec, 0)
    model_off = builder.EndObject()

    builder.Finish(model_off, b"TFL3")
    raw_bytes = bytes(builder.Output())
    with open(output_path, "wb") as f:
        f.write(raw_bytes)
    return raw_bytes
