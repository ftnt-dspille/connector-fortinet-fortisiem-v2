"""
Copyright start
MIT License
Copyright (c) 2026 Fortinet Inc
Copyright end
"""
from connectors.core.connector import Connector, get_logger

from .operations import operations, _check_health

logger = get_logger('fortinet-fortisiemv2')


class FortiSIEM(Connector):
    def execute(self, config, operation, params, **kwargs):
        action = operations.get(operation)
        logger.info('Action name {0}'.format(action))
        return action(config, params)

    def check_health(self, config):
        return _check_health(config)
