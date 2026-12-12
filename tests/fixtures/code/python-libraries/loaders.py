"""Unsafe loaders and TLS checks turned off."""
import pickle
import ssl

import numpy as np
import requests
import torch
import yaml


def load_config(path):
    with open(path) as handle:
        return yaml.load(handle)  # expect: AA113/medium


def load_config_safely(path):
    with open(path) as handle:
        return yaml.load(handle, Loader=yaml.SafeLoader), yaml.safe_load(handle)


def load_model(path):
    weights = torch.load(path, weights_only=True)
    model = torch.load(path)  # expect: AA113/low
    cache = pickle.load(open(path, "rb"))  # expect: AA113/low
    arrays = np.load(path), np.load(path, allow_pickle=True)  # expect: AA113/low
    return weights, model, cache, arrays


def fetch(url):
    requests.get(url, timeout=10)
    requests.get(url, verify=False, timeout=10)  # expect: AA114/medium
    return ssl._create_unverified_context()  # expect: AA114/medium
