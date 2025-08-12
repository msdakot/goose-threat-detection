"""
Core Goose subagent framework for specialized threat detection tasks.
"""
import asyncio
import time
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, List
from loguru import logger
import uuid

from models.types import SubagentTask, SubagentResult


class GooseSubagent(ABC):
    """
    Base class for all Goose specialized subagents.
    Each subagent performs a specific task in the threat detection pipeline.
    """
    
    def __init__(self, agent_name: str, version: str = "1.0.0"):
        self.agent_name = agent_name
        self.version = version
        self.agent_id = str(uuid.uuid4())
        self.is_initialized = False
        self.capabilities = []
        
    @abstractmethod
    async def initialize(self) -> bool:
        """Initialize the subagent with required resources."""
        pass
    
    @abstractmethod
    async def execute_task(self, task: SubagentTask) -> SubagentResult:
        """Execute a specific task assigned to this subagent."""
        pass
    
    @abstractmethod
    async def cleanup(self) -> None:
        """Clean up resources when shutting down."""
        pass
    
    async def health_check(self) -> Dict[str, Any]:
        """Perform health check on the subagent."""
        return {
            "agent_name": self.agent_name,
            "agent_id": self.agent_id,
            "version": self.version,
            "is_initialized": self.is_initialized,
            "capabilities": self.capabilities,
            "status": "healthy" if self.is_initialized else "not_initialized"
        }
    
    def get_info(self) -> Dict[str, Any]:
        """Get basic information about this subagent."""
        return {
            "agent_name": self.agent_name,
            "agent_id": self.agent_id,
            "version": self.version,
            "capabilities": self.capabilities
        }


class GooseOrchestrator:
    """
    Orchestrator for managing and coordinating multiple Goose subagents.
    """
    
    def __init__(self):
        self.subagents: Dict[str, GooseSubagent] = {}
        self.task_queue = asyncio.Queue()
        self.results: Dict[str, SubagentResult] = {}
        self.is_running = False
        
    async def register_subagent(self, subagent: GooseSubagent) -> bool:
        """Register a new subagent with the orchestrator."""
        try:
            if await subagent.initialize():
                self.subagents[subagent.agent_name] = subagent
                logger.info(f"🪿 Registered subagent: {subagent.agent_name}")
                return True
            else:
                logger.error(f"Failed to initialize subagent: {subagent.agent_name}")
                return False
        except Exception as e:
            logger.error(f"Error registering subagent {subagent.agent_name}: {str(e)}")
            return False
    
    async def submit_task(self, agent_name: str, task_data: Dict[str, Any], 
                         dependencies: List[str] = None, priority: int = 1) -> str:
        """Submit a task to a specific subagent."""
        task = SubagentTask(
            agent_type=agent_name,
            input_data=task_data,
            dependencies=dependencies or [],
            priority=priority
        )
        
        await self.task_queue.put((priority, task))
        logger.debug(f"🪿 Submitted task {task.task_id} to {agent_name}")
        return task.task_id
    
    async def execute_task(self, task: SubagentTask) -> SubagentResult:
        """Execute a single task using the appropriate subagent."""
        start_time = time.time()
        
        if task.agent_type not in self.subagents:
            return SubagentResult(
                task_id=task.task_id,
                agent_type=task.agent_type,
                result_data={},
                success=False,
                error_message=f"Subagent {task.agent_type} not found",
                execution_time=time.time() - start_time
            )
        
        try:
            subagent = self.subagents[task.agent_type]
            result = await subagent.execute_task(task)
            result.execution_time = time.time() - start_time
            
            # Store result for potential dependencies
            self.results[task.task_id] = result
            
            logger.debug(f"🪿 Completed task {task.task_id} in {result.execution_time:.2f}s")
            return result
            
        except Exception as e:
            logger.error(f"Error executing task {task.task_id}: {str(e)}")
            return SubagentResult(
                task_id=task.task_id,
                agent_type=task.agent_type,
                result_data={},
                success=False,
                error_message=str(e),
                execution_time=time.time() - start_time
            )
    
    async def execute_pipeline(self, pipeline_tasks: List[Dict[str, Any]]) -> Dict[str, SubagentResult]:
        """Execute a pipeline of dependent tasks."""
        task_ids = []
        results = {}
        
        # Submit all tasks
        for task_config in pipeline_tasks:
            task_id = await self.submit_task(
                agent_name=task_config["agent_name"],
                task_data=task_config["task_data"],
                dependencies=task_config.get("dependencies", []),
                priority=task_config.get("priority", 1)
            )
            task_ids.append(task_id)
        
        # Execute tasks in order, respecting dependencies
        while task_ids:
            # Get highest priority task without unmet dependencies
            _, task = await self.task_queue.get()
            
            # Check if dependencies are met
            dependencies_met = all(
                dep_id in self.results and self.results[dep_id].success 
                for dep_id in task.dependencies
            )
            
            if not dependencies_met:
                # Put task back in queue with lower priority
                await self.task_queue.put((task.priority + 1, task))
                continue
            
            # Execute the task
            result = await self.execute_task(task)
            results[task.task_id] = result
            
            if task.task_id in task_ids:
                task_ids.remove(task.task_id)
        
        return results
    
    async def get_agent_status(self) -> Dict[str, Dict[str, Any]]:
        """Get status of all registered subagents."""
        status = {}
        for name, agent in self.subagents.items():
            status[name] = await agent.health_check()
        return status
    
    async def shutdown(self):
        """Shutdown all subagents and cleanup resources."""
        logger.info("🪿 Shutting down Goose orchestrator...")
        
        for agent_name, agent in self.subagents.items():
            try:
                await agent.cleanup()
                logger.info(f"🪿 Cleaned up subagent: {agent_name}")
            except Exception as e:
                logger.error(f"Error cleaning up {agent_name}: {str(e)}")
        
        self.subagents.clear()
        self.is_running = False
        logger.info("🪿 Goose orchestrator shutdown complete")


class GooseTaskChain:
    """
    Helper class for building task execution chains.
    """
    
    def __init__(self, orchestrator: GooseOrchestrator):
        self.orchestrator = orchestrator
        self.chain: List[Dict[str, Any]] = []
    
    def add_task(self, agent_name: str, task_data: Dict[str, Any], 
                 depends_on: List[str] = None, priority: int = 1) -> 'GooseTaskChain':
        """Add a task to the chain."""
        self.chain.append({
            "agent_name": agent_name,
            "task_data": task_data,
            "dependencies": depends_on or [],
            "priority": priority
        })
        return self
    
    async def execute(self) -> Dict[str, SubagentResult]:
        """Execute the task chain."""
        return await self.orchestrator.execute_pipeline(self.chain)
    
    def clear(self) -> 'GooseTaskChain':
        """Clear the task chain."""
        self.chain.clear()
        return self
